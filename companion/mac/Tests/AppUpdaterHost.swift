// Compile alongside VioletAgent/UpdaterPolicy.swift and run the resulting host executable.
import Foundation

@main
enum AppUpdaterHost {
    static func main() throws {
        let validKey = Data(repeating: 0x42, count: 32).base64EncodedString()
        let shortKey = Data(repeating: 0x42, count: 16).base64EncodedString()

        // 1. Public key validation
        precondition(UpdaterPolicy.publicKeyOK(validKey))
        precondition(!UpdaterPolicy.publicKeyOK(shortKey))
        precondition(!UpdaterPolicy.publicKeyOK(""))
        precondition(!UpdaterPolicy.publicKeyOK("not-base64!!!"))
        precondition(!UpdaterPolicy.publicKeyOK(validKey + "\n"))
        precondition(!UpdaterPolicy.publicKeyOK(nil))

        // 2. Feed URL validation
        let prodFeed = URL(string: UpdaterPolicy.productionFeedURLString)!
        precondition(UpdaterPolicy.feedURLOK(UpdaterPolicy.productionFeedURLString, allowStaging: false) == prodFeed)
        precondition(UpdaterPolicy.feedURLOK("http://downloads.tellviolet.com/mac/appcast.xml", allowStaging: false) == nil)
        precondition(UpdaterPolicy.feedURLOK("https://evil.example/mac/appcast.xml", allowStaging: false) == nil)
        precondition(UpdaterPolicy.feedURLOK("http://127.0.0.1:8080/appcast.xml", allowStaging: false) == nil)
        precondition(UpdaterPolicy.feedURLOK("http://127.0.0.1:8080/appcast.xml", allowStaging: true) != nil)
        precondition(UpdaterPolicy.feedURLOK("http://user:pass@127.0.0.1:8080/appcast.xml", allowStaging: true) == nil)

        // 3. Enclosure URL & item validation
        let validDMG = URL(string: "https://downloads.tellviolet.com/mac/Violet-Agent-1.2-macos-arm64.dmg")!
        let validZip = URL(string: "https://downloads.tellviolet.com/mac/Violet-Agent-1.2-macos-arm64.zip")!
        let badPkg = URL(string: "https://downloads.tellviolet.com/mac/Violet-Agent-1.2.pkg")!
        let badHost = URL(string: "https://github.com/Immortal-Protocols/VioletOS/releases/download/v1.2/Violet.dmg")!
        let badPort = URL(string: "https://downloads.tellviolet.com:8443/mac/Violet-Agent-1.2.dmg")!
        let badPrefix = URL(string: "https://downloads.tellviolet.com/other/Violet-Agent-1.2.dmg")!
        let badCreds = URL(string: "https://user@downloads.tellviolet.com/mac/Violet-Agent-1.2.dmg")!

        precondition(UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: validDMG, feedURL: prodFeed, allowStaging: false))
        precondition(UpdaterPolicy.itemAllowed(installationType: nil, isInformationOnly: false, fileURL: validZip, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "package", isInformationOnly: false, fileURL: validDMG, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: true, fileURL: validDMG, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: badPkg, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: badHost, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: badPort, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: badPrefix, feedURL: prodFeed, allowStaging: false))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: badCreds, feedURL: prodFeed, allowStaging: false))

        let stagingFeed = URL(string: "http://127.0.0.1:9999/appcast.xml")!
        let stagingDMG = URL(string: "http://127.0.0.1:9999/Violet-Agent-1.2-macos-arm64.dmg")!
        let wrongPortDMG = URL(string: "http://127.0.0.1:9998/Violet-Agent-1.2-macos-arm64.dmg")!
        precondition(UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: stagingDMG, feedURL: stagingFeed, allowStaging: true))
        precondition(!UpdaterPolicy.itemAllowed(installationType: "application", isInformationOnly: false, fileURL: wrongPortDMG, feedURL: stagingFeed, allowStaging: true))

        // 4. Bundle configuration validation (fail-closed)
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("violet-updater-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let app = tmp.appendingPathComponent("Violet Agent.app")
        let fw = app.appendingPathComponent("Contents/Frameworks/Sparkle.framework")
        let res = app.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: fw, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: res, withIntermediateDirectories: true)
        try Data("bin".utf8).write(to: fw.appendingPathComponent("Sparkle"))
        try Data("MIT".utf8).write(to: res.appendingPathComponent("LICENSE-Sparkle.txt"))

        let goodInfo: [String: Any] = [
            "CFBundleIdentifier": UpdaterPolicy.bundleIdentifier,
            "CFBundleShortVersionString": "1.1",
            "CFBundleVersion": "2",
            "SUFeedURL": UpdaterPolicy.productionFeedURLString,
            "SUPublicEDKey": validKey,
            "SUEnableAutomaticChecks": false,
            "SUAllowsAutomaticUpdates": false,
            "SUAutomaticallyUpdate": false,
            "SUEnableSystemProfiling": false,
            "SUShowReleaseNotes": false,
            "SUVerifyUpdateBeforeExtraction": true,
            "SURequireSignedFeed": true,
            "SUSignedFeedFailureExpirationInterval": 0,
        ]

        guard case .success(let cfg) = UpdaterPolicy.validateConfiguration(info: goodInfo, bundleURL: app) else {
            fatalError("Expected valid configuration to pass")
        }
        precondition(!cfg.allowStaging)
        precondition(cfg.feedURL == prodFeed)

        // Missing signed feed requirement fails closed
        var badInfo = goodInfo
        badInfo["SURequireSignedFeed"] = false
        precondition(UpdaterPolicy.validateConfiguration(info: badInfo, bundleURL: app) == .failure(.invalidBooleanSetting("SURequireSignedFeed", expected: true)))

        // Non-zero expiration interval fails closed
        badInfo = goodInfo
        badInfo["SUSignedFeedFailureExpirationInterval"] = 1
        precondition(UpdaterPolicy.validateConfiguration(info: badInfo, bundleURL: app) == .failure(.invalidIntegerSetting("SUSignedFeedFailureExpirationInterval", expected: 0)))

        // Forbidden sandbox XPC setting fails closed
        badInfo = goodInfo
        badInfo["SUEnableInstallerLauncherService"] = true
        precondition(UpdaterPolicy.validateConfiguration(info: badInfo, bundleURL: app) == .failure(.forbiddenSetting("SUEnableInstallerLauncherService")))

        // Forbidden scheduled interval fails closed
        badInfo = goodInfo
        badInfo["SUScheduledCheckInterval"] = 86400
        precondition(UpdaterPolicy.validateConfiguration(info: badInfo, bundleURL: app) == .failure(.forbiddenSetting("SUScheduledCheckInterval")))

        // Leftover XPC bundle fails closed
        let xpcDir = fw.appendingPathComponent("XPCServices/Downloader.xpc")
        try FileManager.default.createDirectory(at: xpcDir, withIntermediateDirectories: true)
        precondition(UpdaterPolicy.validateConfiguration(info: goodInfo, bundleURL: app) == .failure(.unexpectedXPCServices))
        try FileManager.default.removeItem(at: fw.appendingPathComponent("XPCServices"))

        // Missing license fails closed
        try FileManager.default.removeItem(at: res.appendingPathComponent("LICENSE-Sparkle.txt"))
        precondition(UpdaterPolicy.validateConfiguration(info: goodInfo, bundleURL: app) == .failure(.missingLicense))
        try Data("MIT".utf8).write(to: res.appendingPathComponent("LICENSE-Sparkle.txt"))

        // 5. Persistent automatic checks default (ON by default, persists OFF)
        let suite = "com.immortal.violet.updater.test.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        precondition(UpdaterPolicy.automaticChecksDefault(in: defaults) == true)
        defaults.set(false, forKey: UpdaterPolicy.automaticChecksDefaultsKey)
        precondition(UpdaterPolicy.automaticChecksDefault(in: defaults) == false)
        defaults.set(true, forKey: UpdaterPolicy.automaticChecksDefaultsKey)
        precondition(UpdaterPolicy.automaticChecksDefault(in: defaults) == true)

        precondition(UpdateChannel.saved(in: defaults) == .stable)
        precondition(UpdateChannel.stable.accepts(nil) && !UpdateChannel.stable.accepts("beta"))
        defaults.set("beta", forKey: UpdateChannel.defaultsKey)
        let beta = UpdateChannel.saved(in: defaults)
        precondition(beta.accepts(nil) && beta.accepts("beta") && !beta.accepts("nightly"))
        precondition(UpdateCandidate(version: "1.5", build: "25", channel: "beta").displayVersion == "1.5 Beta (build 25)")
        defaults.set("unknown", forKey: UpdateChannel.defaultsKey)
        precondition(UpdateChannel.saved(in: defaults) == .stable)

        // 6. Friendly error messages (including Sparkle 4005 wrapping underlying 3002 validation error)
        let sigMsg = UpdaterPolicy.friendlyErrorMessage(domain: "SUSparkleErrorDomain", code: 3001, localizedDescription: "raw")
        precondition(sigMsg.lowercased().contains("signature"))
        let underlying3002 = NSError(domain: "SUSparkleErrorDomain", code: 3002, userInfo: [NSLocalizedDescriptionKey: "EdDSA signature does not match"])
        let wrapped4005 = NSError(
            domain: "SUSparkleErrorDomain",
            code: 4005,
            userInfo: [
                NSLocalizedDescriptionKey: "The update is improperly signed and could not be validated.",
                NSUnderlyingErrorKey: underlying3002,
            ]
        )
        let wrappedMsg = UpdaterPolicy.friendlyErrorMessage(for: wrapped4005)
        precondition(wrappedMsg.lowercased().contains("signature"))
        let dlMsg = UpdaterPolicy.friendlyErrorMessage(domain: "SUSparkleErrorDomain", code: 2001, localizedDescription: "raw")
        precondition(dlMsg.lowercased().contains("download"))

        // 7. Quiet background + immediate return-to-app check schedule (24h background, 5s activation debounce)
        precondition(UpdaterPolicy.defaultPeriodicInterval == 24 * 60 * 60)
        precondition(UpdaterPolicy.foregroundRecheckCooldown == 5)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        precondition(!UpdaterPolicy.shouldCheckOnActivation(automaticChecksEnabled: false, lastCheckedAt: nil, now: now))
        precondition(UpdaterPolicy.shouldCheckOnActivation(automaticChecksEnabled: true, lastCheckedAt: nil, now: now))
        precondition(!UpdaterPolicy.shouldCheckOnActivation(automaticChecksEnabled: true, lastCheckedAt: now.addingTimeInterval(-3), now: now))
        precondition(UpdaterPolicy.shouldCheckOnActivation(automaticChecksEnabled: true, lastCheckedAt: now.addingTimeInterval(-5), now: now))
        precondition(UpdaterPolicy.shouldCheckOnActivation(automaticChecksEnabled: true, lastCheckedAt: now.addingTimeInterval(-30), now: now))

        print("PASS: AppUpdaterHost (all policy, fail-closed, defaults, schedule, and error tests passed)")
    }
}
