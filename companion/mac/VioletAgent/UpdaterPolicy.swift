// Fail-closed configuration, URL/item policy, and state model for Violet Agent's Sparkle 2 updater.
import Foundation

struct UpdateCandidate: Equatable, Sendable {
    let version: String
    let build: String
    let displayVersion: String
    let minimumSystemVersion: String?
    let fileURL: URL?

    init(version: String, build: String, minimumSystemVersion: String? = nil, fileURL: URL? = nil, channel: String? = nil) {
        self.version = version
        self.build = build
        let label = version.isEmpty ? build : version
        self.displayVersion = channel == "beta" ? "\(label) Beta (build \(build))" : label
        self.minimumSystemVersion = minimumSystemVersion
        self.fileURL = fileURL
    }
}

enum UpdaterPhase: Equatable {
    case idle
    case checking
    case downloading(received: UInt64, expected: UInt64?)
    case extracting(progress: Double)
    case readyToInstall(version: String)
    case installing
    case upToDate
    case failed(message: String)

    var isBusy: Bool {
        switch self {
        case .checking, .downloading, .extracting, .installing:
            return true
        case .idle, .readyToInstall, .upToDate, .failed:
            return false
        }
    }

    var isActiveFlow: Bool {
        switch self {
        case .idle, .upToDate:
            return false
        case .checking, .downloading, .extracting, .readyToInstall, .installing, .failed:
            return true
        }
    }
}

struct ValidatedUpdaterConfig: Equatable {
    let feedURL: URL
    let publicEDKey: String
    let bundleVersion: String
    let shortVersion: String
    let allowStaging: Bool
}

enum UpdaterConfigError: Error, Equatable, CustomStringConvertible {
    case missingFramework
    case unexpectedXPCServices
    case missingLicense
    case invalidBundleIdentifier(String?)
    case missingVersion
    case invalidFeedURL(String?)
    case invalidPublicKey
    case invalidBooleanSetting(String, expected: Bool)
    case invalidIntegerSetting(String, expected: Int)
    case forbiddenSetting(String)

    var description: String {
        switch self {
        case .missingFramework:
            return "Sparkle.framework is not bundled in this app."
        case .unexpectedXPCServices:
            return "Sparkle XPC services must be stripped for non-sandboxed builds."
        case .missingLicense:
            return "Sparkle license notice (LICENSE-Sparkle.txt) is missing."
        case .invalidBundleIdentifier(let got):
            return "Bundle identifier \(got ?? "<missing>") does not match \(UpdaterPolicy.bundleIdentifier)."
        case .missingVersion:
            return "CFBundleVersion or CFBundleShortVersionString is missing."
        case .invalidFeedURL(let got):
            return "Feed URL \(got ?? "<missing>") is not allowed."
        case .invalidPublicKey:
            return "SUPublicEDKey is missing or not a 32-byte base64 Ed25519 public key."
        case .invalidBooleanSetting(let key, let expected):
            return "Info.plist \(key) must be \(expected)."
        case .invalidIntegerSetting(let key, let expected):
            return "Info.plist \(key) must be \(expected)."
        case .forbiddenSetting(let key):
            return "Info.plist \(key) must not be set."
        }
    }
}

enum UpdateChannel: String {
    case stable, beta

    static let defaultsKey = "agentUpdateChannel"

    static func saved(in defaults: UserDefaults) -> Self {
        Self(rawValue: defaults.string(forKey: defaultsKey) ?? "") ?? .stable
    }

    // Sparkle always includes untagged stable releases.
    var allowedChannels: Set<String> { self == .beta ? ["beta"] : [] }

    func accepts(_ channel: String?) -> Bool {
        channel.map(allowedChannels.contains) ?? true
    }
}

enum UpdaterPolicy {
    static let productionFeedURLString = "https://downloads.tellviolet.com/mac/appcast.xml"
    static let productionHost = "downloads.tellviolet.com"
    static let productionPathPrefix = "/mac/"
    static let bundleIdentifier = "com.immortal.violet.agent"
    static let stagingAllowKey = "VioletAllowStagingFeed"
    static let automaticChecksDefaultsKey = "automaticUpdateChecks"
    static let defaultPeriodicInterval: TimeInterval = 24 * 60 * 60
    static let foregroundRecheckCooldown: TimeInterval = 5

    static func shouldCheckOnActivation(
        automaticChecksEnabled: Bool,
        lastCheckedAt: Date?,
        now: Date = Date(),
        cooldown: TimeInterval = foregroundRecheckCooldown
    ) -> Bool {
        guard automaticChecksEnabled else { return false }
        guard let lastCheckedAt else { return true }
        return now.timeIntervalSince(lastCheckedAt) >= cooldown
    }

    static let allowedArchiveExtensions = [".dmg", ".zip", ".tar.xz", ".tar.gz", ".tar.bz2"]

    static let requiredBooleans: [(String, Bool)] = [
        ("SUEnableAutomaticChecks", false),
        ("SUAllowsAutomaticUpdates", false),
        ("SUAutomaticallyUpdate", false),
        ("SUEnableSystemProfiling", false),
        ("SUShowReleaseNotes", false),
        ("SUVerifyUpdateBeforeExtraction", true),
        ("SURequireSignedFeed", true),
    ]

    static let requiredIntegers: [(String, Int)] = [
        ("SUSignedFeedFailureExpirationInterval", 0),
    ]

    static let forbiddenKeys: [String] = [
        "SUEnableInstallerLauncherService",
        "SUEnableDownloaderService",
        "SUScheduledCheckInterval",
    ]

    static func publicKeyOK(_ value: Any?) -> Bool {
        guard let str = value as? String, !str.isEmpty else { return false }
        // Strict base64 decode (no ignoring unknown characters) yielding a 32-byte Ed25519 public key.
        guard let data = Data(base64Encoded: str, options: []), data.count == 32 else { return false }
        return data.base64EncodedString() == str
    }

    static func feedURLOK(_ value: Any?, allowStaging: Bool) -> URL? {
        guard let raw = value as? String, !raw.isEmpty else { return nil }
        if !allowStaging {
            guard raw == productionFeedURLString else { return nil }
            return URL(string: raw)
        }
        if raw == productionFeedURLString {
            return URL(string: raw)
        }
        guard let comps = URLComponents(string: raw),
              let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host?.lowercased(),
              host == "127.0.0.1" || host == "localhost",
              comps.user == nil,
              comps.password == nil,
              !comps.path.isEmpty,
              let url = comps.url else {
            return nil
        }
        return url
    }

    static func enclosureURLOK(_ url: URL, feedURL: URL, allowStaging: Bool) -> Bool {
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              comps.user == nil,
              comps.password == nil else {
            return false
        }
        let lowerPath = comps.path.lowercased()
        guard allowedArchiveExtensions.contains(where: { lowerPath.hasSuffix($0) }) else {
            return false
        }
        let scheme = comps.scheme?.lowercased()
        let host = comps.host?.lowercased()
        if !allowStaging {
            return scheme == "https"
                && host == productionHost
                && comps.port == nil
                && comps.path.hasPrefix(productionPathPrefix)
        }
        guard let feedComps = URLComponents(url: feedURL, resolvingAgainstBaseURL: false) else {
            return false
        }
        if scheme == "https" && host == productionHost && comps.port == nil && comps.path.hasPrefix(productionPathPrefix) {
            return true
        }
        return scheme == feedComps.scheme?.lowercased()
            && host == feedComps.host?.lowercased()
            && (host == "127.0.0.1" || host == "localhost")
            && comps.port == feedComps.port
    }

    static func itemAllowed(
        installationType: String?,
        isInformationOnly: Bool,
        fileURL: URL?,
        feedURL: URL,
        allowStaging: Bool
    ) -> Bool {
        let type = installationType ?? "application"
        guard type == "application", !isInformationOnly, let fileURL else {
            return false
        }
        return enclosureURLOK(fileURL, feedURL: feedURL, allowStaging: allowStaging)
    }

    static func validateConfiguration(
        info: [String: Any],
        bundleURL: URL,
        fileManager: FileManager = .default
    ) -> Result<ValidatedUpdaterConfig, UpdaterConfigError> {
        let fwURL = bundleURL.appendingPathComponent("Contents/Frameworks/Sparkle.framework", isDirectory: true)
        let fwBinary = fwURL.appendingPathComponent("Sparkle")
        guard fileManager.fileExists(atPath: fwBinary.path) else {
            return .failure(.missingFramework)
        }

        if let enumerator = fileManager.enumerator(at: fwURL, includingPropertiesForKeys: nil) {
            for case let item as URL in enumerator {
                if item.pathExtension.lowercased() == "xpc" {
                    return .failure(.unexpectedXPCServices)
                }
            }
        }

        let licenseURL = bundleURL.appendingPathComponent("Contents/Resources/LICENSE-Sparkle.txt")
        guard fileManager.fileExists(atPath: licenseURL.path) else {
            return .failure(.missingLicense)
        }

        let gotBundleID = info["CFBundleIdentifier"] as? String
        guard gotBundleID == bundleIdentifier else {
            return .failure(.invalidBundleIdentifier(gotBundleID))
        }

        guard let bundleVersion = info["CFBundleVersion"] as? String,
              !bundleVersion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let shortVersion = info["CFBundleShortVersionString"] as? String,
              !shortVersion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .failure(.missingVersion)
        }

        let allowStaging = isStrictBool(info[stagingAllowKey]) == true

        guard let feedURL = feedURLOK(info["SUFeedURL"], allowStaging: allowStaging) else {
            return .failure(.invalidFeedURL(info["SUFeedURL"] as? String))
        }

        guard publicKeyOK(info["SUPublicEDKey"]), let publicKey = info["SUPublicEDKey"] as? String else {
            return .failure(.invalidPublicKey)
        }

        for (key, expected) in requiredBooleans {
            guard isStrictBool(info[key]) == expected else {
                return .failure(.invalidBooleanSetting(key, expected: expected))
            }
        }

        for (key, expected) in requiredIntegers {
            guard isStrictInt(info[key]) == expected else {
                return .failure(.invalidIntegerSetting(key, expected: expected))
            }
        }

        for key in forbiddenKeys where info[key] != nil {
            return .failure(.forbiddenSetting(key))
        }

        return .success(
            ValidatedUpdaterConfig(
                feedURL: feedURL,
                publicEDKey: publicKey,
                bundleVersion: bundleVersion,
                shortVersion: shortVersion,
                allowStaging: allowStaging
            )
        )
    }

    static func automaticChecksDefault(in defaults: UserDefaults) -> Bool {
        if defaults.object(forKey: automaticChecksDefaultsKey) == nil {
            return true
        }
        return defaults.bool(forKey: automaticChecksDefaultsKey)
    }

    static func friendlyErrorMessage(for error: NSError) -> String {
        if containsSparkleError(error, codes: [3001, 3002, 2]) {
            return "The update failed signature verification and was not installed."
        }
        return friendlyErrorMessage(
            domain: error.domain,
            code: error.code,
            localizedDescription: error.localizedDescription
        )
    }

    static func friendlyErrorMessage(domain: String, code: Int, localizedDescription: String) -> String {
        let lower = localizedDescription.lowercased()
        if domain == "SUSparkleErrorDomain" {
            if lower.contains("improperly signed") || lower.contains("signature") || lower.contains("eddsa") {
                return "The update failed signature verification and was not installed."
            }
            switch code {
            case 3001, 3002, 2: // SUSignatureError, SUValidationError, SUInsufficientSigningError
                return "The update failed signature verification and was not installed."
            case 1000, 1002: // SUAppcastParseError, SUAppcastError
                return "Could not verify the update feed. Try again later."
            case 2001: // SUDownloadError
                return "The update download failed. Check your connection and try again."
            case 3000: // SUUnarchivingError
                return "Could not unpack the downloaded update. Try again."
            case 4000, 4001, 4004, 4005, 4012:
                return "Could not install the update. Make sure Violet Agent is in a writable folder and try again."
            default:
                break
            }
        }
        if domain == NSURLErrorDomain {
            return "Could not reach the update server. Check your connection and try again."
        }
        let trimmed = localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "The update could not be completed. Try again." : trimmed
    }

    private static func containsSparkleError(_ error: NSError, codes: Set<Int>) -> Bool {
        var stack: [NSError] = [error]
        var seen = Set<ObjectIdentifier>()
        while let current = stack.popLast() {
            let oid = ObjectIdentifier(current)
            if !seen.insert(oid).inserted { continue }
            if current.domain == "SUSparkleErrorDomain", codes.contains(current.code) {
                return true
            }
            if let underlying = current.userInfo[NSUnderlyingErrorKey] as? NSError {
                stack.append(underlying)
            }
            if let multiple = current.userInfo[NSMultipleUnderlyingErrorsKey] as? [NSError] {
                stack.append(contentsOf: multiple)
            }
        }
        return false
    }

    private static func isStrictBool(_ value: Any?) -> Bool? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) == CFBooleanGetTypeID() else { return nil }
        return num.boolValue
    }

    private static func isStrictInt(_ value: Any?) -> Int? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) != CFBooleanGetTypeID() else { return nil }
        let intVal = num.intValue
        guard Double(intVal) == num.doubleValue else { return nil }
        return intVal
    }
}
