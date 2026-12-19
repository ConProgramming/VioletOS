// Unified capability execution runtime, FIFO async serial resource lanes,
// stat-keyed SHA-256 digest cache, and backend protocol decoupling server/UI from Emulator.
// Pure Foundation + CryptoKit + Darwin so standalone host tests compile directly with `swiftc`.
import CoreFoundation
import CryptoKit
import Darwin
import Foundation

// MARK: - Async Serial Lane (FIFO Actor Mutex)

actor AsyncSerialLane {
    private var isLocked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        if !isLocked {
            isLocked = true
            return
        }
        await withCheckedContinuation { cont in
            waiters.append(cont)
        }
    }

    func release() {
        if waiters.isEmpty {
            isLocked = false
        } else {
            let next = waiters.removeFirst()
            next.resume()
        }
    }

    func run<T>(_ operation: @Sendable () async throws -> T) async rethrows -> T {
        await acquire()
        defer { release() }
        return try await operation()
    }
}

// MARK: - Stat-Keyed SHA-256 Digest Cache

final class OSStatusDigestCache: @unchecked Sendable {
    private struct StatKey: Equatable {
        let ino: UInt64
        let mtimeSec: Int
        let mtimeNsec: Int
        let size: off_t
    }

    private struct Entry {
        let key: StatKey
        let sha256: String
    }

    private let lock = NSLock()
    private var cache: [String: Entry] = [:]

    func sha256Hex(for url: URL) -> String? {
        var st = Darwin.stat()
        guard stat(url.path, &st) == 0 else {
            lock.lock()
            cache.removeValue(forKey: url.path)
            lock.unlock()
            return nil
        }
        let key = StatKey(
            ino: UInt64(st.st_ino),
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec,
            size: st.st_size
        )

        lock.lock()
        if let hit = cache[url.path], hit.key == key {
            lock.unlock()
            return hit.sha256
        }
        lock.unlock()

        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            return nil
        }
        let digest = Data(SHA256.hash(data: data)).map { String(format: "%02x", $0) }.joined()

        lock.lock()
        cache[url.path] = Entry(key: key, sha256: digest)
        lock.unlock()
        return digest
    }

    func invalidate(url: URL? = nil) {
        lock.lock()
        if let url {
            cache.removeValue(forKey: url.path)
        } else {
            cache.removeAll()
        }
        lock.unlock()
    }
}

// MARK: - Execution Context & Backend Snapshots

struct CapabilityExecutionContext: Sendable {
    let caller: CapabilityAudience
    let supportDirectory: URL
    let activeWorkspace: URL?
    let localRepo: URL?
    let activePhoneKey: String?
    let isEmulatorTarget: Bool

    init(
        caller: CapabilityAudience,
        supportDirectory: URL,
        activeWorkspace: URL? = nil,
        localRepo: URL? = nil,
        activePhoneKey: String? = nil,
        isEmulatorTarget: Bool = true
    ) {
        self.caller = caller
        self.supportDirectory = supportDirectory.standardizedFileURL
        self.activeWorkspace = activeWorkspace?.standardizedFileURL
        self.localRepo = localRepo?.standardizedFileURL
        self.activePhoneKey = activePhoneKey
        self.isEmulatorTarget = isEmulatorTarget
    }

    var pathValidatorContext: CapabilityPathValidator.Context {
        CapabilityPathValidator.Context(
            supportDirectory: supportDirectory,
            activeWorkspace: activeWorkspace,
            activePhoneKey: activePhoneKey
        )
    }
}

struct CapabilityGlassSnapshot: Codable, Equatable, Sendable {
    let running: Bool
    let ready: Bool
    let port: Int
    let baseURL: String?
    let pid: Int?

    init(running: Bool, ready: Bool, port: Int, baseURL: String?, pid: Int?) {
        self.running = running
        self.ready = ready
        self.port = port
        self.baseURL = baseURL
        self.pid = pid
    }
}

struct CapabilityLogsSnapshot: Codable, Equatable, Sendable {
    let source: String
    let path: String
    let tail: Int
    let lines: [String]
    let text: String

    init(source: String, path: String, tail: Int, lines: [String], text: String) {
        self.source = source
        self.path = path
        self.tail = tail
        self.lines = lines
        self.text = text
    }
}

struct CapabilityInitfsEntry: Codable, Equatable, Sendable {
    let path: String
    let size: Int
    let mode: UInt32
    let isDirectory: Bool
    let isExecutable: Bool

    init(path: String, size: Int, mode: UInt32, isDirectory: Bool, isExecutable: Bool) {
        self.path = path
        self.size = size
        self.mode = mode
        self.isDirectory = isDirectory
        self.isExecutable = isExecutable
    }
}

struct CapabilityInitfsSnapshot: Codable, Equatable, Sendable {
    let path: String
    let entries: [CapabilityInitfsEntry]

    init(path: String, entries: [CapabilityInitfsEntry]) {
        self.path = path
        self.entries = entries
    }
}

struct CapabilityAppEntry: Codable, Equatable, Sendable {
    let name: String
    let title: String
    let bytes: Int?
    let builtIn: Bool
    let runningOnPhone: Bool

    init(name: String, title: String, bytes: Int?, builtIn: Bool, runningOnPhone: Bool) {
        self.name = name
        self.title = title
        self.bytes = bytes
        self.builtIn = builtIn
        self.runningOnPhone = runningOnPhone
    }
}

struct CapabilityInitfsAppEntry: Codable, Equatable, Sendable {
    let name: String
    let title: String

    init(name: String, title: String) {
        self.name = name
        self.title = title
    }
}

struct CapabilityAppsSnapshot: Codable, Equatable, Sendable {
    let online: Bool
    let freeBytes: Int64?
    let pythonInstalled: Bool?
    let apps: [CapabilityAppEntry]
    let initfsApps: [CapabilityInitfsAppEntry]
    let initfsAppNames: [String]

    init(
        online: Bool,
        freeBytes: Int64?,
        pythonInstalled: Bool?,
        apps: [CapabilityAppEntry],
        initfsApps: [CapabilityInitfsAppEntry],
        initfsAppNames: [String]? = nil
    ) {
        self.online = online
        self.freeBytes = freeBytes
        self.pythonInstalled = pythonInstalled
        self.apps = apps
        self.initfsApps = initfsApps
        self.initfsAppNames = initfsAppNames ?? initfsApps.map(\.name)
    }
}

struct CapabilityStatusSnapshot: Sendable {
    let pid: Int32
    let supportDir: String
    let socketPath: String
    let state: String
    let on: Bool
    let running: Bool
    let ramAttached: Bool
    let emulatorPaired: Bool
    let emulatorOnline: Bool
    let physicalPhonePaired: Bool
    let error: String?
    let repoPath: String?
    let osJSON: Data
    let powerJSON: Data?
    let compositorJSON: Data?
    let pidRecordJSON: Data?
    let glass: CapabilityGlassSnapshot
    // Track 4 (HVF)
    let accel: String?
    let accelPolicy: String?
    let accelFallbackReason: String?
    let pollFPS: Double?
    let bootMetricsJSON: Data?
    let compositorMsJSON: Data?
    // Track 3 (VSHM)
    let shmJSON: Data?
    // Track 1 (VHSP Hot-Swap)
    let vhspReady: Bool?
    let hotswapJSON: Data?
    // VAUD Host Audio
    let audioJSON: Data?

    init(
        pid: Int32,
        supportDir: String,
        socketPath: String,
        state: String,
        on: Bool,
        running: Bool,
        ramAttached: Bool,
        emulatorPaired: Bool,
        emulatorOnline: Bool,
        physicalPhonePaired: Bool,
        error: String? = nil,
        repoPath: String? = nil,
        osJSON: Data,
        powerJSON: Data? = nil,
        compositorJSON: Data? = nil,
        pidRecordJSON: Data? = nil,
        glass: CapabilityGlassSnapshot,
        accel: String? = nil,
        accelPolicy: String? = nil,
        accelFallbackReason: String? = nil,
        pollFPS: Double? = nil,
        bootMetricsJSON: Data? = nil,
        compositorMsJSON: Data? = nil,
        shmJSON: Data? = nil,
        vhspReady: Bool? = nil,
        hotswapJSON: Data? = nil,
        audioJSON: Data? = nil
    ) {
        self.pid = pid
        self.supportDir = supportDir
        self.socketPath = socketPath
        self.state = state
        self.on = on
        self.running = running
        self.ramAttached = ramAttached
        self.emulatorPaired = emulatorPaired
        self.emulatorOnline = emulatorOnline
        self.physicalPhonePaired = physicalPhonePaired
        self.error = error
        self.repoPath = repoPath
        self.osJSON = osJSON
        self.powerJSON = powerJSON
        self.compositorJSON = compositorJSON
        self.pidRecordJSON = pidRecordJSON
        self.glass = glass
        self.accel = accel
        self.accelPolicy = accelPolicy
        self.accelFallbackReason = accelFallbackReason
        self.pollFPS = pollFPS
        self.bootMetricsJSON = bootMetricsJSON
        self.compositorMsJSON = compositorMsJSON
        self.shmJSON = shmJSON
        self.vhspReady = vhspReady
        self.hotswapJSON = hotswapJSON
        self.audioJSON = audioJSON
    }
}

enum CapabilityResponsePayload: Sendable {
    case json(Data)
    case png(Data, width: Int, height: Int, source: String)
}

protocol CapabilityControlBackend: AnyObject, Sendable {
    var supportDirectory: URL { get }
    var socketPath: String? { get }
    var imageWidth: Int { get }
    var imageHeight: Int { get }

    func acquireInstanceLock() throws -> Bool
    func statusSnapshot() async throws -> CapabilityStatusSnapshot
    func osStatusJSON() async throws -> Data
    func captureScreenshotPNG(source: String) async throws -> Data
    func readLogs(source: String, tail: Int) async throws -> CapabilityLogsSnapshot
    func listInitfs(base: String) async throws -> CapabilityInitfsSnapshot
    func listApps() async throws -> CapabilityAppsSnapshot
    func glassStatus() async throws -> CapabilityGlassSnapshot
    func shmStatsJSON() async throws -> Data
    func uiTreeJSON() async throws -> Data
    func uiRegionColorJSON(argumentsData: Data) async throws -> Data
    func captureMacWindowScreenshotPNG() async throws -> Data
    func twinStatusJSON() async throws -> Data
    func execute(
        capability: CapabilityID,
        argumentsData: Data,
        context: CapabilityExecutionContext
    ) async throws -> CapabilityResponsePayload
}

extension CapabilityControlBackend {
    func shmStatsJSON() async throws -> Data {
        Data("{\"ok\":true,\"ready\":false}".utf8)
    }

    func uiTreeJSON() async throws -> Data {
        Data("{\"ok\":true,\"schema\":\"violet.ui_tree.v1\",\"active_app\":\"home\",\"locked\":false,\"covers\":false,\"asleep\":false,\"focused\":true,\"frame_seq\":0,\"screen\":[720,1600],\"tree\":{\"schema\":\"violet.ui_tree.v1\",\"app\":\"home\",\"screen\":[720,1600],\"elements\":[]}}".utf8)
    }

    func uiRegionColorJSON(argumentsData: Data) async throws -> Data {
        throw CapabilityError.unavailable("Region color sampling is unavailable on this backend.")
    }

    func captureMacWindowScreenshotPNG() async throws -> Data {
        throw CapabilityError.unavailable("Mac window screenshot capture is unavailable on this backend.")
    }

    func twinStatusJSON() async throws -> Data {
        Data("{\"ok\":true,\"mode\":\"stock\",\"appliedGeneration\":0}".utf8)
    }
}

// MARK: - Semantic UI Tree Boundary

/// The runtime envelope describes trusted foreground and protection state. The
/// app supplies only its own bounded tree, which must never replace that state.
enum SemanticUITree {
    static let schema = "violet.ui_tree.v1"
    static let screen = [720, 1600]
    static let maxTreeBytes = 16 * 1024
    private static let maxLegacyTreeBytes = 24 * 1024
    private static let maxEnvelopeBytes = 32 * 1024
    private static let selectors = ["element", "package", "label"]

    private static func boolean(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }

    private static func integer(_ value: Any) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              let result = Int(exactly: number.doubleValue), Int32(exactly: result) != nil else { return nil }
        return result
    }

    private static func integers(_ value: Any?) -> [Int]? {
        guard let values = value as? [Any] else { return nil }
        let numbers = values.compactMap(integer)
        return numbers.count == values.count ? numbers : nil
    }

    static func isInteractive(_ root: [String: Any]) -> Bool {
        boolean(root["focused"]) == true && boolean(root["locked"]) == false
            && boolean(root["covers"]) == false && boolean(root["asleep"]) == false
    }

    static func decode(_ data: Data) throws -> [String: Any] {
        guard data.count <= maxEnvelopeBytes else {
            throw CapabilityError.payloadTooLarge("UI tree envelope exceeds its size limit.")
        }
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CapabilityError.internalError("Invalid live UI tree envelope.")
        }
        return try normalize(root)
    }

    static func normalize(_ root: [String: Any]) throws -> [String: Any] {
        guard root["schema"] as? String == schema, boolean(root["ok"]) == true,
              let activeApp = root["active_app"] as? String, !activeApp.isEmpty,
              integers(root["screen"]) == screen, foreground(in: root) != nil else {
            throw CapabilityError.internalError("Invalid live UI tree envelope.")
        }
        var normalized = root
        let owner = normalized.removeValue(forKey: "tree_owner")
        let rawTree = normalized.removeValue(forKey: "tree_json")
        let legacy = normalized.removeValue(forKey: "tree")
        let reportedError = normalized.removeValue(forKey: "tree_error")
        guard isInteractive(root) else { return normalized }

        if owner != nil || rawTree != nil {
            // The owner can differ from the display's active_app (for example,
            // a helper). Only the trusted runtime's tree_owner is authoritative.
            guard legacy == nil,
                  let appOwner = owner as? String, !appOwner.isEmpty,
                  let raw = rawTree as? String, raw.utf8.count <= maxTreeBytes,
                  let tree = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any],
                  valid(tree, owner: appOwner, requireEnabled: true) else {
                normalized["tree_error"] = "invalid_semantic_tree"
                return normalized
            }
            normalized["tree"] = tree
        } else if let legacy {
            guard let tree = legacy as? [String: Any],
                  let data = try? JSONSerialization.data(withJSONObject: tree), data.count <= maxLegacyTreeBytes,
                  valid(tree, owner: activeApp, requireEnabled: false) else {
                normalized["tree_error"] = "invalid_semantic_tree"
                return normalized
            }
            normalized["tree"] = tree
        } else if reportedError as? String == "snapshot_too_large" {
            // The trusted runtime omitted an escaped snapshot that could not
            // fit its wire lane. Keep the diagnostic, without any app payload.
            normalized["tree_error"] = "snapshot_too_large"
        }
        return normalized
    }

    private static func valid(_ tree: [String: Any], owner: String, requireEnabled: Bool) -> Bool {
        guard tree["schema"] as? String == schema, tree["app"] as? String == owner,
              integers(tree["screen"]) == screen,
              let elements = tree["elements"] as? [[String: Any]], elements.count <= 512 else { return false }
        for element in elements {
            guard let id = element["id"] as? String, !id.isEmpty,
                  let role = element["role"] as? String, !role.isEmpty,
                  element["label"] is String,
                  let visible = boolean(element["visible"]),
                  !requireEnabled || boolean(element["enabled"]) != nil,
                  let rect = integers(element["rect"]), rect.count == 4,
                  rect[2] >= 0, rect[3] >= 0,
                  !visible || (rect[2] > 0 && rect[3] > 0) else { return false }
            if let package = element["package"], !(package is String) { return false }
            for key in ["enabled", "disabled", "hidden"] {
                if let value = element[key], boolean(value) == nil { return false }
            }
        }
        return true
    }

    struct Foreground: Equatable {
        let app: String
        let pid: UInt32?

        func matches(app currentApp: String, pid currentPID: UInt32) -> Bool {
            let name = currentApp.isEmpty || currentApp == "apps" ? "home" : currentApp
            guard app == name else { return false }
            // Older runtime envelopes have no PID. Keep their app-name check;
            // a newer explicit zero means that no app process was in front.
            return pid.map { $0 != 0 && $0 == currentPID } ?? true
        }
    }

    static func foreground(in root: [String: Any]) -> Foreground? {
        guard let app = root["active_app"] as? String, !app.isEmpty else { return nil }
        guard let value = root["fg_pid"] else { return Foreground(app: app, pid: nil) }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              let pid = UInt32(exactly: number.doubleValue) else { return nil }
        return Foreground(app: app, pid: pid)
    }

    private static func intersectsScreen(_ r: [Int]) -> Bool {
        guard r.count == 4, r.allSatisfy({ Int32(exactly: $0) != nil }) else { return false }
        return r[2] > 0 && r[3] > 0 && r[0] < screen[0] && r[1] < screen[1]
            && r[0] + r[2] > 0 && r[1] + r[3] > 0
    }

    static func center(of r: [Int]) -> (x: Int, y: Int)? {
        guard intersectsScreen(r) else { return nil }
        let x = r[0] + r[2] / 2
        let y = r[1] + r[3] / 2
        guard x >= 0 && x < screen[0] && y >= 0 && y < screen[1] else { return nil }
        return (x, y)
    }

    /// Explicit rects are intentionally supported by region color and the
    /// existing direct UI tap path; they are never silently combined with IDs.
    static func explicitRect(_ arguments: [String: Any]) throws -> [Int]? {
        guard let value = arguments["rect"] else { return nil }
        guard !selectors.contains(where: { arguments[$0] != nil }) else {
            throw CapabilityError.invalidArgument("Provide a rect or semantic selectors, not both.")
        }
        guard let rect = integers(value), intersectsScreen(rect) else {
            throw CapabilityError.invalidArgument("Expected a valid intersecting [x,y,w,h] rect.")
        }
        return rect
    }

    /// All provided selectors must agree. Count matches before considering
    /// visibility so duplicated labels/IDs can never select a different item.
    static func resolve(_ arguments: [String: Any], in root: [String: Any]) throws -> (rect: [Int], element: [String: Any]) {
        var query: [String: String] = [:]
        for key in selectors where arguments[key] != nil {
            guard let raw = arguments[key] as? String else {
                throw CapabilityError.invalidArgument("Expected a non-empty string for '\(key)'.")
            }
            let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty else {
                throw CapabilityError.invalidArgument("Expected a non-empty string for '\(key)'.")
            }
            query[key == "element" ? "id" : key] = value
        }
        guard !query.isEmpty else {
            throw CapabilityError.invalidArgument("Provide 'element', 'package', or 'label'.")
        }
        guard isInteractive(root) else {
            throw CapabilityError.conflict("VioletOS screen is locked, asleep, covered, or not focused.")
        }
        let elements = (root["tree"] as? [String: Any])?["elements"] as? [[String: Any]] ?? []
        let matches = elements.filter { element in
            query.allSatisfy { key, value in element[key] as? String == value }
        }
        guard !matches.isEmpty else {
            throw CapabilityError.notFound("UI element not found in the active app.")
        }
        guard matches.count == 1, let element = matches.first else {
            throw CapabilityError.conflict("UI selector is ambiguous; provide a unique semantic ID.")
        }
        guard boolean(element["visible"]) == true, boolean(element["hidden"]) != true,
              boolean(element["enabled"]) != false, boolean(element["disabled"]) != true else {
            throw CapabilityError.conflict("Matched UI element is hidden or disabled.")
        }
        guard let rect = integers(element["rect"]), center(of: rect) != nil else {
            throw CapabilityError.conflict("Matched UI element has an invalid or off-screen center.")
        }
        return (rect, element)
    }
}

// MARK: - Capability Coordinator

final class CapabilityCoordinator: @unchecked Sendable {
    let lifecycleLane = AsyncSerialLane()
    let inputPowerLane = AsyncSerialLane()
    let ramTransferLane = AsyncSerialLane()
    let buildLane = AsyncSerialLane()
    let digestCache = OSStatusDigestCache()

    private let backend: CapabilityControlBackend
    private let stateLock = NSLock()
    private var _authRequired: Bool

    init(backend: CapabilityControlBackend, authRequired: Bool = true) {
        self.backend = backend
        self._authRequired = authRequired
    }

    var authRequired: Bool {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _authRequired
        }
        set {
            stateLock.lock()
            _authRequired = newValue
            stateLock.unlock()
        }
    }

    func execute(
        capability: CapabilityID,
        argumentsData: Data = Data(),
        context: CapabilityExecutionContext
    ) async throws -> CapabilityResponsePayload {
        let spec = CapabilityCatalog.spec(for: capability)
        guard spec.audiences.contains(context.caller) else {
            throw CapabilityError.forbidden(
                "Capability '\(capability.rawValue)' is not permitted for caller '\(context.caller.rawValue)'."
            )
        }
        guard context.isEmulatorTarget else {
            throw CapabilityError.forbidden(
                "Emulator capability '\(capability.rawValue)' cannot target a physical handset."
            )
        }

        // Fast-path read operations bypass all mutating lanes so slow builds/reboots never starve telemetry.
        if spec.lane == .readFast {
            return try await executeFastRead(capability: capability, argumentsData: argumentsData, context: context)
        }

        // Two-phase build + optional initfs patch/reboot: never hold buildLane across lifecycleLane (Red-Team #10).
        if capability == .osBuildApp {
            return try await executeOSBuildApp(argumentsData: argumentsData, context: context)
        }

        // Built-in ROM app replacement runs on lifecycleLane; user VBDL1 install runs on ramTransferLane.
        if capability == .appsInstall {
            let input = try decodeInput(AppInstallInput.self, from: argumentsData)
            let cleanName = try CapabilityPathValidator.validateAppName(input.name)
            let isBuiltIn: Bool
            if let snap = try? await backend.listInitfs(base: "active") {
                isBuiltIn = snap.entries.contains { $0.path == "apps/\(cleanName)" }
            } else {
                isBuiltIn = false
            }
            let targetLane = isBuiltIn ? lifecycleLane : ramTransferLane
            return try await targetLane.run { [backend] in
                try await backend.execute(capability: capability, argumentsData: argumentsData, context: context)
            }
        }

        let lane: AsyncSerialLane
        switch spec.lane {
        case .lifecycle: lane = lifecycleLane
        case .inputPower: lane = inputPowerLane
        case .ramTransfer: lane = ramTransferLane
        case .build: lane = buildLane
        case .readFast: lane = inputPowerLane
        }

        return try await lane.run { [backend] in
            try await backend.execute(capability: capability, argumentsData: argumentsData, context: context)
        }
    }

    func executeCodexTool(
        name: String,
        arguments: [String: Any],
        context: CapabilityExecutionContext
    ) async -> [String: Any] {
        guard let spec = CapabilityCatalog.spec(forToolName: name) else {
            return CapabilityError.notFound("Unknown emulator tool '\(name)'.").aiToolPayload()
        }
        do {
            var normalizedArgs = arguments
            if spec.id == .screenshot && normalizedArgs["format"] == nil {
                normalizedArgs["format"] = "json"
                if normalizedArgs["outputPath"] == nil {
                    normalizedArgs["outputPath"] = FileManager.default.temporaryDirectory
                        .appendingPathComponent("violet-emu-shot-\(UUID().uuidString.prefix(8)).png")
                        .path
                }
            }
            let argsData = normalizedArgs.isEmpty
                ? Data()
                : try JSONSerialization.data(withJSONObject: normalizedArgs, options: [.sortedKeys])
            let payload = try await execute(capability: spec.id, argumentsData: argsData, context: context)
            let text: String
            switch payload {
            case .json(let data):
                text = String(decoding: data, as: UTF8.self)
            case .png(let data, let width, let height, let source):
                let summary: [String: Any] = [
                    "ok": true,
                    "format": "png",
                    "source": source,
                    "width": width,
                    "height": height,
                    "bytes": data.count,
                ]
                let summaryData = try JSONSerialization.data(withJSONObject: summary, options: [.sortedKeys])
                text = String(decoding: summaryData, as: UTF8.self)
            }
            return [
                "success": true,
                "contentItems": [
                    ["type": "inputText", "text": text]
                ],
            ]
        } catch {
            return CapabilityError.from(error).aiToolPayload()
        }
    }

    // MARK: - Fast Read Handlers

    private func executeFastRead(
        capability: CapabilityID,
        argumentsData: Data,
        context: CapabilityExecutionContext
    ) async throws -> CapabilityResponsePayload {
        switch capability {
        case .capabilitiesList:
            return .json(CapabilityCatalog.capabilitiesManifestData(authRequired: authRequired))

        case .status:
            let snap = try await backend.statusSnapshot()
            let osObj = try JSONSerialization.jsonObject(with: snap.osJSON)
            var dict: [String: Any] = [
                "ok": true,
                "pid": Int(snap.pid),
                "supportDir": snap.supportDir,
                "socketPath": snap.socketPath,
                "state": snap.state,
                "on": snap.on,
                "running": snap.running,
                "ramAttached": snap.ramAttached,
                "emulatorPaired": snap.emulatorPaired,
                "emulatorOnline": snap.emulatorOnline,
                "physicalPhonePaired": snap.physicalPhonePaired,
                "os": osObj,
                "glass": [
                    "running": snap.glass.running,
                    "ready": snap.glass.ready,
                    "port": snap.glass.port,
                    "baseURL": snap.glass.baseURL as Any,
                    "pid": snap.glass.pid as Any,
                ],
            ]
            if let err = snap.error { dict["error"] = err }
            if let repoPath = snap.repoPath {
                dict["repoPath"] = repoPath
                dict["canModifyOS"] = true
            } else {
                dict["canModifyOS"] = false
            }
            if let powerJSON = snap.powerJSON,
               let powerObj = try? JSONSerialization.jsonObject(with: powerJSON) {
                dict["power"] = powerObj
            }
            if let cmpsJSON = snap.compositorJSON,
               let cmpsObj = try? JSONSerialization.jsonObject(with: cmpsJSON) {
                dict["compositor"] = cmpsObj
            }
            if let pidJSON = snap.pidRecordJSON,
               let pidObj = try? JSONSerialization.jsonObject(with: pidJSON) {
                dict["pidRecord"] = pidObj
            }
            if let accel = snap.accel { dict["accel"] = accel }
            if let accelPolicy = snap.accelPolicy { dict["accelPolicy"] = accelPolicy }
            if let reason = snap.accelFallbackReason { dict["accelFallbackReason"] = reason }
            if let pollFPS = snap.pollFPS { dict["pollFPS"] = pollFPS }
            if let bmJSON = snap.bootMetricsJSON,
               let bmObj = try? JSONSerialization.jsonObject(with: bmJSON) {
                dict["bootMetrics"] = bmObj
            }
            if let cmpsMsJSON = snap.compositorMsJSON,
               let cmpsMsObj = try? JSONSerialization.jsonObject(with: cmpsMsJSON) {
                dict["compositorMs"] = cmpsMsObj
            }
            if let shmJSON = snap.shmJSON,
               let shmObj = try? JSONSerialization.jsonObject(with: shmJSON) {
                dict["shm"] = shmObj
            }
            if let vhspReady = snap.vhspReady { dict["vhspReady"] = vhspReady }
            if let hotswapJSON = snap.hotswapJSON,
               let hsObj = try? JSONSerialization.jsonObject(with: hotswapJSON) {
                dict["hotswap"] = hsObj
            }
            if let audioJSON = snap.audioJSON,
               let audioObj = try? JSONSerialization.jsonObject(with: audioJSON) {
                dict["audio"] = audioObj
            }
            return .json(try Self.encodeJSONObject(dict))

        case .osStatus:
            let raw = try await backend.osStatusJSON()
            guard var dict = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
                throw CapabilityError.internalError("Invalid OS status JSON.")
            }
            dict["ok"] = true
            return .json(try Self.encodeJSONObject(dict))

        case .screenshot:
            let input = argumentsData.isEmpty
                ? ScreenshotInput()
                : try decodeInput(ScreenshotInput.self, from: argumentsData)
            guard input.source == "ram" || input.source == "phonelink" else {
                throw CapabilityError.invalidArgument(
                    "Unsupported screenshot source '\(input.source)'. Expected ram|phonelink."
                )
            }
            guard input.format == "png" || input.format == "json" else {
                throw CapabilityError.invalidArgument(
                    "Unsupported screenshot format '\(input.format)'. Expected png|json."
                )
            }
            let png = try await backend.captureScreenshotPNG(source: input.source)
            let w = backend.imageWidth
            let h = backend.imageHeight

            if let rawOut = input.outputPath?.trimmingCharacters(in: .whitespacesAndNewlines), !rawOut.isEmpty {
                let targetURL = try CapabilityPathValidator.writeScreenshotPNG(
                    png,
                    to: URL(fileURLWithPath: rawOut),
                    context: context.pathValidatorContext
                )
                return .json(try Self.encodeJSONObject([
                    "ok": true,
                    "format": "png",
                    "source": input.source,
                    "path": targetURL.path,
                    "bytes": png.count,
                    "width": w,
                    "height": h,
                ]))
            }
            if input.format == "json" {
                return .json(try Self.encodeJSONObject([
                    "ok": true,
                    "format": "png",
                    "source": input.source,
                    "width": w,
                    "height": h,
                    "imageBase64": png.base64EncodedString(),
                ]))
            }
            return .png(png, width: w, height: h, source: input.source)

        case .logs:
            let input = argumentsData.isEmpty
                ? LogsInput()
                : try decodeInput(LogsInput.self, from: argumentsData)
            let snap = try await backend.readLogs(source: input.source, tail: input.tail)
            return .json(try Self.encodeJSONObject([
                "ok": true,
                "source": snap.source,
                "path": snap.path,
                "tail": snap.tail,
                "lineCount": snap.lines.count,
                "lines": snap.lines,
                "text": snap.text,
            ]))

        case .osInitfsList:
            let input = argumentsData.isEmpty
                ? InitfsListInput()
                : try decodeInput(InitfsListInput.self, from: argumentsData)
            let snap = try await backend.listInitfs(base: input.base)
            let entriesObj = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(snap.entries))
            return .json(try Self.encodeJSONObject([
                "ok": true,
                "path": snap.path,
                "entryCount": snap.entries.count,
                "entries": entriesObj,
            ]))

        case .appsList:
            let snap = try await backend.listApps()
            let appsPayload: [[String: Any]] = snap.apps.map { app in
                var row: [String: Any] = [
                    "name": app.name,
                    "title": app.title,
                    "builtIn": app.builtIn,
                    "runningOnPhone": app.runningOnPhone,
                ]
                if let bytes = app.bytes { row["bytes"] = bytes }
                return row
            }
            let initfsPayload: [[String: Any]] = snap.initfsApps.map {
                ["name": $0.name, "title": $0.title]
            }
            var out: [String: Any] = [
                "ok": true,
                "online": snap.online,
                "apps": appsPayload,
                "initfsApps": initfsPayload,
                "initfsAppNames": snap.initfsAppNames,
            ]
            if let free = snap.freeBytes { out["freeBytes"] = free }
            if let py = snap.pythonInstalled { out["pythonInstalled"] = py }
            return .json(try Self.encodeJSONObject(out))

        case .glassStatus:
            let snap = try await backend.glassStatus()
            var out: [String: Any] = [
                "ok": true,
                "running": snap.running,
                "ready": snap.ready,
                "port": snap.port,
            ]
            if let base = snap.baseURL { out["baseURL"] = base }
            if let pid = snap.pid { out["pid"] = pid }
            return .json(try Self.encodeJSONObject(out))

        case .shmStats:
            let raw = try await backend.shmStatsJSON()
            return .json(raw)

        case .uiTree:
            let raw = try await backend.uiTreeJSON()
            return .json(raw)

        case .uiRegionColor:
            let raw = try await backend.uiRegionColorJSON(argumentsData: argumentsData)
            return .json(raw)

        case .uiMacWindowScreenshot:
            let png = try await backend.captureMacWindowScreenshotPNG()
            let (w, h): (Int, Int) = {
                guard png.count >= 24 else { return (0, 0) }
                let width = Int(png[16]) << 24 | Int(png[17]) << 16 | Int(png[18]) << 8 | Int(png[19])
                let height = Int(png[20]) << 24 | Int(png[21]) << 16 | Int(png[22]) << 8 | Int(png[23])
                return (width, height)
            }()
            return .png(png, width: w, height: h, source: "mac_window")

        case .twinStatus:
            let raw = try await backend.twinStatusJSON()
            return .json(raw)

        default:
            throw CapabilityError.internalError("Unhandled fast-read capability '\(capability.rawValue)'.")
        }
    }

    // MARK: - Two-Phase os.build_app

    private func executeOSBuildApp(
        argumentsData: Data,
        context: CapabilityExecutionContext
    ) async throws -> CapabilityResponsePayload {
        let input = try decodeInput(OSBuildAppInput.self, from: argumentsData)
        _ = try CapabilityPathValidator.validateAppName(input.name)

        // Phase 1 (buildLane only): build binary without patching initfs or holding lifecycleLane.
        let buildOnlyInput = OSBuildAppInput(
            name: input.name,
            arch: input.arch,
            offline: input.offline,
            patchInitfs: false,
            title: input.title,
            reboot: false
        )
        let buildOnlyData = try JSONEncoder().encode(buildOnlyInput)
        let buildPayload = try await buildLane.run { [backend] in
            try await backend.execute(capability: .osBuildApp, argumentsData: buildOnlyData, context: context)
        }

        guard case .json(let buildJSONData) = buildPayload,
              var buildDict = try JSONSerialization.jsonObject(with: buildJSONData) as? [String: Any] else {
            return buildPayload
        }

        guard input.patchInitfs,
              let builtPath = buildDict["path"] as? String,
              !builtPath.isEmpty else {
            buildDict["patched"] = false
            buildDict["rebooted"] = false
            return .json(try Self.encodeJSONObject(buildDict))
        }

        // Phase 2: Prefer live RAM hot-swap (VHSP) when ready and not explicitly disabled;
        // otherwise fall back to initfs patch + reboot on lifecycleLane.
        let useHotSwap: Bool = {
            if input.hotswap == false { return false }
            return true
        }()
        if useHotSwap, let statusSnap = try? await backend.statusSnapshot(), statusSnap.vhspReady == true {
            let hsInput = AppHotSwapInput(
                name: input.name,
                binaryPath: builtPath,
                dataBase64: nil,
                title: input.title,
                launch: true,
                persist: true,
                allowShadow: true
            )
            let hsData = try JSONEncoder().encode(hsInput)
            if let hsPayload = try? await ramTransferLane.run({ [backend] in
                try await backend.execute(capability: .appsHotswap, argumentsData: hsData, context: context)
            }), case .json(let hsJSONData) = hsPayload,
               let hsDict = try? JSONSerialization.jsonObject(with: hsJSONData) as? [String: Any],
               (hsDict["ok"] as? Bool) == true {
                buildDict["patched"] = true
                buildDict["hotSwapped"] = true
                buildDict["rebooted"] = false
                buildDict["hotswap"] = hsDict
                return .json(try Self.encodeJSONObject(buildDict))
            }
        }

        // Phase 2 fallback (lifecycleLane only, after buildLane has exited): patch initfs + optional reboot.
        let titles: [String: String] = {
            if let title = input.title?.trimmingCharacters(in: .whitespacesAndNewlines), !title.isEmpty {
                return [input.name: title]
            }
            return [:]
        }()
        let patchInput = PatchInitfsInput(
            base: "active",
            set: [PatchInitfsSetItem(path: "apps/\(input.name)", sourcePath: builtPath, dataBase64: nil, mode: 0o100755)],
            remove: [],
            titles: titles,
            reboot: input.reboot
        )
        let patchData = try JSONEncoder().encode(patchInput)
        let patchPayload = try await lifecycleLane.run { [backend] in
            try await backend.execute(capability: .osInitfsPatch, argumentsData: patchData, context: context)
        }
        if case .json(let patchJSONData) = patchPayload,
           let patchDict = try JSONSerialization.jsonObject(with: patchJSONData) as? [String: Any] {
            buildDict["patched"] = true
            buildDict["rebooted"] = patchDict["rebooted"] ?? false
            if let entryCount = patchDict["entryCount"] { buildDict["entryCount"] = entryCount }
            if let byteCount = patchDict["byteCount"] { buildDict["byteCount"] = byteCount }
            if let status = patchDict["status"] { buildDict["status"] = status }
        }
        return .json(try Self.encodeJSONObject(buildDict))
    }

    // MARK: - Helpers

    private func decodeInput<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        let payload = data.isEmpty ? Data("{}".utf8) : data
        do {
            return try JSONDecoder().decode(T.self, from: payload)
        } catch {
            throw CapabilityError.invalidArgument("Invalid parameters: \(error.localizedDescription)")
        }
    }

    private static func encodeJSONObject(_ dict: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])
    }
}
