// Pure-Foundation host verification suite for the VioletOS Capability Runtime:
// 1. CapabilityCatalog schema parity & .macChat vs .emulatorBuilder tool gating
// 2. CapabilityPathValidator canonicalization, macOS /tmp->/private/tmp, symlink/traversal/sensitive-dir blocks
// 3. Live EmulatorControlServer over Unix domain socket: /v1/capabilities, authToken (403/200/no-auth),
//    two-phase os.build_app (non-overlapping buildLane -> lifecycleLane), and 32-client concurrent lane stress
// 4. EmulatorRAMInspector concurrent drainRuntimeLog, EmulatorOSStore stat cache + RENAME_SWAP rollback,
//    and BuyVioletVisibility physical phone "emulator" name isolation
import CryptoKit
import Darwin
import Foundation

@main
enum CapabilityRuntimeHost {
    private struct Failure: Error, CustomStringConvertible {
        let message: String
        var description: String { message }
    }

    static func main() async throws {
        try testCatalogAndAudiences()
        try testPathValidator()
        try testSemanticUITree()
        try await testLiveControlServerAndConcurrencyStress()
        try testRAMInspectorOSStoreAndBuyVioletIsolation()
        print("CapabilityRuntimeHost: all tests passed")
    }

    private static func check(
        _ condition: @autoclosure () throws -> Bool,
        _ message: @autoclosure () -> String,
        file: StaticString = #file,
        line: UInt = #line
    ) throws {
        if !(try condition()) {
            throw Failure(message: "\(file):\(line): assertion failed: \(message())")
        }
    }

    private static func makeTempDir(tag: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("violet-cap-host-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return url
    }

    private static func testSemanticUITree() throws {
        let schema = SemanticUITree.schema
        let screen = SemanticUITree.screen
        let element: [String: Any] = ["id": "task.save", "role": "button", "label": "Save", "rect": [40, 100, 120, 80], "visible": true, "enabled": true, "package": "testapp"]
        func tree(owner: String = "testapp", elements: [[String: Any]] = []) -> [String: Any] {
            ["schema": schema, "app": owner, "screen": screen, "elements": elements]
        }
        let envelope: [String: Any] = ["ok": true, "schema": schema, "active_app": "helper", "screen": screen,
                                        "focused": true, "locked": false, "asleep": false, "covers": false, "fg_pid": 7]
        func escaped(_ body: [String: Any]) throws -> [String: Any] {
            var root = envelope
            root["tree_owner"] = "testapp"
            root["tree_json"] = String(decoding: try JSONSerialization.data(withJSONObject: body), as: UTF8.self)
            return root
        }
        func expectFailure(_ body: () throws -> Void, _ message: String) throws {
            do { try body() }
            catch is CapabilityError { return }
            throw Failure(message: message)
        }
        let raw = try escaped(tree(elements: [element]))
        let normalized = try SemanticUITree.decode(JSONSerialization.data(withJSONObject: raw))
        try check(normalized["tree_owner"] == nil && normalized["tree_json"] == nil, "Raw app metadata leaked")
        try check((normalized["tree"] as? [String: Any])?["app"] as? String == "testapp", "Authoritative owner was rejected for helper")
        let resolved = try SemanticUITree.resolve(["element": "task.save"], in: normalized)
        try check(resolved.rect == [40, 100, 120, 80], "Stable ID did not resolve")
        try check(SemanticUITree.center(of: resolved.rect)?.x == 100, "Incorrect rect center")
        let identity = SemanticUITree.foreground(in: normalized)
        try check(identity?.matches(app: "helper", pid: 7) == true, "Matching trusted foreground identity rejected")
        try check(identity?.matches(app: "helper", pid: 8) == false, "Changed PID accepted")
        try check(identity?.matches(app: "different", pid: 7) == false, "Changed foreground app accepted")
        var legacyIdentity = normalized
        legacyIdentity.removeValue(forKey: "fg_pid")
        try check(SemanticUITree.foreground(in: legacyIdentity)?.matches(app: "helper", pid: 8) == true, "Legacy foreground name fallback failed")
        legacyIdentity["fg_pid"] = 0
        try check(SemanticUITree.foreground(in: legacyIdentity)?.matches(app: "helper", pid: 0) == false, "Absent foreground accepted")
        _ = try SemanticUITree.resolve(["package": "testapp", "label": "Save"], in: normalized)
        try expectFailure({ _ = try SemanticUITree.resolve(["element": "task.save", "label": "Wrong"], in: normalized) }, "Conflicting selectors selected by OR")
        var legacy = envelope
        legacy["active_app"] = "testapp"
        legacy["tree"] = tree(elements: [element])
        let normalizedLegacy = try SemanticUITree.normalize(legacy)
        try check(normalizedLegacy["tree"] != nil, "Legacy Home tree was rejected")
        var omitted = envelope
        omitted["tree_error"] = "snapshot_too_large"
        try check(try SemanticUITree.normalize(omitted)["tree_error"] as? String == "snapshot_too_large", "Trusted size diagnostic discarded")
        omitted["locked"] = true
        try check(try SemanticUITree.normalize(omitted)["tree_error"] == nil, "Protected screen retained stale tree metadata")
        legacy["active_app"] = "another"
        try check(try SemanticUITree.normalize(legacy)["tree"] == nil, "Mismatched legacy owner accepted")
        for flag in ["locked", "asleep", "covers", "focused"] {
            var protected = raw
            protected[flag] = flag != "focused"
            let result = try SemanticUITree.normalize(protected)
            try check(result["tree"] == nil && result["tree_json"] == nil, "Protected UI leaked app tree")
            try expectFailure({ _ = try SemanticUITree.resolve(["label": "Save"], in: result) }, "Protected UI accepted semantic tap")
        }
        for invalid in [tree(owner: "evil", elements: [element]),
                        ["schema": "wrong", "app": "testapp", "screen": screen, "elements": [element]],
                        ["schema": schema, "app": "testapp", "screen": [720, 100], "elements": [element]],
                        tree(elements: [["id": "bad"]])] {
            let result = try SemanticUITree.normalize(escaped(invalid))
            try check(result["tree"] == nil && result["tree_error"] != nil, "Malformed app tree accepted")
        }
        var malformed = raw
        malformed["tree_json"] = "{} , \"locked\":false"
        try check(try SemanticUITree.normalize(malformed)["tree"] == nil, "Injected root syntax accepted")
        malformed["tree_json"] = String(repeating: "x", count: SemanticUITree.maxTreeBytes + 1)
        try check(try SemanticUITree.normalize(malformed)["tree"] == nil, "Oversized tree accepted")
        var duplicate = element
        duplicate["id"] = "task.other"
        let ambiguous = try SemanticUITree.normalize(escaped(tree(elements: [element, duplicate])))
        try expectFailure({ _ = try SemanticUITree.resolve(["label": "Save"], in: ambiguous) }, "Duplicate label accepted")
        _ = try SemanticUITree.resolve(["element": "task.other"], in: ambiguous)
        for (key, value) in [("visible", false), ("enabled", false), ("disabled", true), ("hidden", true)] {
            var inaccessible = element
            inaccessible[key] = value
            let result = try SemanticUITree.normalize(escaped(tree(elements: [inaccessible])))
            try expectFailure({ _ = try SemanticUITree.resolve(["element": "task.save"], in: result) }, "Hidden or disabled element accepted")
        }
        var offscreen = element
        offscreen["rect"] = [-100, 40, 110, 100]
        let clipped = try SemanticUITree.normalize(escaped(tree(elements: [offscreen])))
        try expectFailure({ _ = try SemanticUITree.resolve(["element": "task.save"], in: clipped) }, "Offscreen center was clamped to another control")
        try check(try SemanticUITree.explicitRect(["rect": [-100, 40, 110, 100]]) != nil, "Intentional clipped sample region rejected")
        try check(SemanticUITree.center(of: [Int.max, 0, 100, 100]) == nil, "Overflowing direct rect accepted")
        try expectFailure({ _ = try SemanticUITree.explicitRect(["rect": [true, 0, 10, 10]]) }, "Boolean coordinate accepted")
        try expectFailure({ _ = try SemanticUITree.explicitRect(["rect": [0, 0, 10, 10], "label": "Save"]) }, "Rect plus selector accepted")
    }

    // MARK: - 1. Catalog & Audience Gating

    private static func testCatalogAndAudiences() throws {
        let allIDs = Set(CapabilityID.allCases)
        let specIDs = Set(CapabilityCatalog.specs.map(\.id))
        try check(allIDs == specIDs, "CapabilityCatalog.specs must cover every CapabilityID")
        try check(CapabilityCatalog.specs.count == CapabilityID.allCases.count, "Duplicate CapabilitySpec IDs found")

        let manifest = CapabilityCatalog.capabilitiesManifest(authRequired: true)
        try check(manifest.ok, "Manifest ok must be true")
        try check(manifest.protocolVersion == CapabilityCatalog.protocolVersion, "Protocol version mismatch")
        try check(manifest.authRequired == true, "authRequired mismatch")
        try check(manifest.capabilities.count == CapabilityCatalog.specs.count, "Manifest capability count mismatch")

        let macTools = CapabilityCatalog.codexTools(for: .macChat)
        let macToolNames = Set(macTools.compactMap { $0["name"] as? String })
        try check(macToolNames.contains("emulator_status"), "macChat missing emulator_status")
        try check(macToolNames.contains("emulator_os_build_app"), "macChat missing emulator_os_build_app")
        try check(macToolNames.contains("emulator_apps_build"), "macChat missing emulator_apps_build")
        try check(macToolNames.contains("emulator_os_initfs_patch"), "macChat missing emulator_os_initfs_patch")
        try check(!macToolNames.contains("emulator_disk_reset"), "macChat must not expose emulator_disk_reset")
        try check(!macToolNames.contains("emulator_input_touch"), "macChat must not expose low-level emulator_input_touch")

        let builderTools = CapabilityCatalog.codexTools(for: .emulatorBuilder)
        let builderToolNames = Set(builderTools.compactMap { $0["name"] as? String })
        let expectedBuilder: Set<String> = [
            "emulator_status",
            "emulator_screenshot",
            "emulator_input_tap",
            "emulator_input_swipe",
            "emulator_input_home",
            "emulator_input_text",
            "emulator_input_key",
            "emulator_input_multitouch",
            "emulator_shm_stats",
            "emulator_ui_tree",
            "emulator_ui_tap",
            "emulator_ui_region_color",
            "emulator_logs",
            "emulator_apps_list",
            "emulator_apps_launch",
        ]
        try check(builderToolNames == expectedBuilder, "Unexpected emulatorBuilder tools: \(builderToolNames)")
        for name in builderToolNames {
            try check(!name.hasPrefix("emulator_os_"), "emulatorBuilder must exclude os.* tool \(name)")
            try check(name != "emulator_disk_reset", "emulatorBuilder must exclude disk.reset")
        }

        // Verify .unifiedBuilder has BOTH user-app/preview tools AND OS-edit tools, but still excludes disk.reset.
        let unifiedTools = CapabilityCatalog.codexTools(for: .unifiedBuilder)
        let unifiedToolNames = Set(unifiedTools.compactMap { $0["name"] as? String })
        let requiredUnified: Set<String> = [
            "emulator_os_build_app",
            "emulator_apps_hotswap",
            "emulator_apps_rollback",
            "emulator_os_reset",
            "emulator_apps_build",
            "emulator_apps_install",
            "emulator_screenshot",
            "emulator_ui_tree",
            "emulator_ui_region_color",
        ]
        for req in requiredUnified {
            try check(unifiedToolNames.contains(req), "unifiedBuilder missing required tool \(req)")
        }
        try check(!unifiedToolNames.contains("emulator_disk_reset"), "unifiedBuilder must exclude emulator_disk_reset")
        try check(CapabilityCatalog.builderAudience(canModifyOS: true) == .unifiedBuilder, "builderAudience(canModifyOS: true) must be .unifiedBuilder")
        try check(CapabilityCatalog.builderAudience(canModifyOS: false) == .emulatorBuilder, "builderAudience(canModifyOS: false) must be .emulatorBuilder")

        // Verify schema JSON round-trips cleanly.
        for tool in macTools {
            let schema = tool["inputSchema"] as? [String: Any]
            try check(schema?["type"] as? String == "object", "Tool schema must be JSON object")
        }

        // Verify error rendering parity.
        let err = CapabilityError.forbidden("denied")
        try check(err.httpStatus == 403, "forbidden must map to 403")
        try check(err.httpJSON["errorCode"] as? String == "forbidden", "errorCode mismatch")
        let ai = err.aiToolPayload()
        try check(ai["success"] as? Bool == false, "aiToolPayload success must be false")
    }

    // MARK: - 2. Path Validator

    private static func testPathValidator() throws {
        let root = try makeTempDir(tag: "pathval")
        defer { try? FileManager.default.removeItem(at: root) }

        let support = root.appendingPathComponent("support", isDirectory: true)
        let activeWS = support.appendingPathComponent("phones/emu_key/workspace", isDirectory: true)
        let otherPhoneWS = support.appendingPathComponent("phones/phys_key/workspace", isDirectory: true)
        let macBuildsWS = support.appendingPathComponent("mac-builds/demo", isDirectory: true)
        try FileManager.default.createDirectory(at: activeWS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: otherPhoneWS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: macBuildsWS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: support.appendingPathComponent("emulator", isDirectory: true), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: support.appendingPathComponent("Codex", isDirectory: true), withIntermediateDirectories: true)

        let pairingKeys = support.appendingPathComponent("pairing-keys.json")
        try Data("{}".utf8).write(to: pairingKeys)
        let emuSecret = support.appendingPathComponent("emulator/secret.json")
        try Data("{}".utf8).write(to: emuSecret)
        let codexSecret = support.appendingPathComponent("Codex/auth.json")
        try Data("{}".utf8).write(to: codexSecret)
        let siblingFile = otherPhoneWS.appendingPathComponent("secret.txt")
        try Data("secret".utf8).write(to: siblingFile)

        let ctx = CapabilityPathValidator.Context(
            supportDirectory: support,
            activeWorkspace: activeWS,
            activePhoneKey: "emu_key"
        )

        // Valid app names vs invalid.
        try check(CapabilityPathValidator.validateAppName("hello_1-a") == "hello_1-a", "Valid app name rejected")
        for bad in ["", "too_long_app_name", "BadCase", "../evil", "a/b", ".", ".."] {
            var threw = false
            do { _ = try CapabilityPathValidator.validateAppName(bad) } catch { threw = true }
            try check(threw, "Expected validateAppName to reject '\(bad)'")
        }

        // macOS /tmp -> /private/tmp & /var/folders -> /private/var/folders must work.
        let tmpName = "vcap-\(UUID().uuidString).bin"
        let slashTmpFile = URL(fileURLWithPath: "/tmp/\(tmpName)")
        try Data([1, 2, 3, 4]).write(to: slashTmpFile)
        defer { try? FileManager.default.removeItem(at: slashTmpFile) }
        let validatedTmp = try CapabilityPathValidator.validateReadableFile(at: slashTmpFile.path, maxBytes: 1024, context: ctx)
        try check(validatedTmp.path == "/private/tmp/\(tmpName)", "Expected canonical /private/tmp path, got \(validatedTmp.path)")

        let varFile = FileManager.default.temporaryDirectory.appendingPathComponent("vcap-\(UUID().uuidString).bin")
        try Data([5, 6]).write(to: varFile)
        defer { try? FileManager.default.removeItem(at: varFile) }
        let validatedVar = try CapabilityPathValidator.validateReadableFile(at: varFile.path, maxBytes: 1024, context: ctx)
        try check(FileManager.default.fileExists(atPath: validatedVar.path), "Validated /var/folders file must exist")

        // Reject leaf symlinks.
        let symlinkFile = root.appendingPathComponent("link.bin")
        try FileManager.default.createSymbolicLink(at: symlinkFile, withDestinationURL: varFile)
        var threwLink = false
        do { _ = try CapabilityPathValidator.validateReadableFile(at: symlinkFile.path, maxBytes: 1024, context: ctx) } catch { threwLink = true }
        try check(threwLink, "Leaf symlink must be rejected")

        // Reject .., NUL, and relative paths.
        for badPath in ["/tmp/../etc/passwd", "/tmp/bad\0name", "relative/path.bin"] {
            var threw = false
            do { _ = try CapabilityPathValidator.validateReadableFile(at: badPath, maxBytes: 1024, context: ctx) } catch { threw = true }
            try check(threw, "Expected validateReadableFile to reject '\(badPath)'")
        }

        // Reject sensitive paths (including case-variant ~/.SSH).
        let home = NSHomeDirectory()
        for sensitive in [
            "/System/Library/CoreServices/SystemVersion.plist",
            home + "/.ssh/id_rsa",
            home + "/.SSH/id_rsa",
            home + "/Library/Keychains/login.keychain-db",
            pairingKeys.path,
            emuSecret.path,
            codexSecret.path,
            siblingFile.path,
        ] {
            var threw = false
            do { _ = try CapabilityPathValidator.validateReadableFile(at: sensitive, maxBytes: 1024 * 1024, context: ctx) } catch { threw = true }
            try check(threw, "Sensitive path must be rejected: \(sensitive)")
        }

        // Screenshot output restrictions & O_EXCL conflict.
        let allowedShot = FileManager.default.temporaryDirectory.appendingPathComponent("vcap-shot-\(UUID().uuidString).png")
        defer { try? FileManager.default.removeItem(at: allowedShot) }
        let writtenShot = try CapabilityPathValidator.writeScreenshotPNG(Data([0x89, 0x50, 0x4E, 0x47]), to: allowedShot, context: ctx)
        try check(writtenShot.path.hasPrefix("/private/"), "Screenshot path must canonicalize under /private/, got \(writtenShot.path)")
        var threwOverwrite = false
        do { _ = try CapabilityPathValidator.writeScreenshotPNG(Data([1]), to: allowedShot, context: ctx) } catch { threwOverwrite = true }
        try check(threwOverwrite, "Screenshot overwrite must be rejected")

        let wsShot = activeWS.appendingPathComponent("screenshots/ws-shot-\(UUID().uuidString).png")
        defer { try? FileManager.default.removeItem(at: wsShot) }
        let writtenWSShot = try CapabilityPathValidator.writeScreenshotPNG(Data([0x89, 0x50, 0x4E, 0x47]), to: wsShot, context: ctx)
        try check(FileManager.default.fileExists(atPath: writtenWSShot.path), "Workspace screenshot must be created")

        for outsideShot in [
            URL(fileURLWithPath: "/tmp/violet-cap-outside-\(UUID().uuidString).png"),
            URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("violet-cap-outside-\(UUID().uuidString).png"),
        ] {
            var threwOutside = false
            do { _ = try CapabilityPathValidator.writeScreenshotPNG(Data([1]), to: outsideShot, context: ctx) } catch { threwOutside = true }
            try check(threwOutside, "Screenshot outside allowed directories must be rejected: \(outsideShot.path)")
        }

        // Workspace validation.
        _ = try CapabilityPathValidator.validateWorkspacePath(activeWS.path, context: ctx)
        _ = try CapabilityPathValidator.validateWorkspacePath(macBuildsWS.path, context: ctx)
        for badWS in [otherPhoneWS.path, root.path, "/tmp"] {
            var threw = false
            do { _ = try CapabilityPathValidator.validateWorkspacePath(badWS, context: ctx) } catch { threw = true }
            try check(threw, "Arbitrary workspacePath must be rejected: \(badWS)")
        }
    }

    // MARK: - 3. Live EmulatorControlServer & Concurrent 32-Client Stress

    private final class MockBackend: CapabilityControlBackend, @unchecked Sendable {
        let supportDirectory: URL
        var socketPath: String? { EmulatorControlServer.shared.socketPath }
        let imageWidth = 720
        let imageHeight = 1600

        private let lock = NSLock()
        var builtArtifactPath: String
        var inBuildCount = 0
        var inLifecycleCount = 0
        var inInputCount = 0
        var maxConcurrentBuild = 0
        var maxConcurrentLifecycle = 0
        var maxConcurrentInput = 0
        var overlapBuildAndLifecycle = false
        var patchedAppsFromBuild: [String] = []
        var slowBuildDelayNs: UInt64 = 40_000_000
        var slowLifecycleDelayNs: UInt64 = 40_000_000

        init(supportDirectory: URL, builtArtifactPath: String) {
            self.supportDirectory = supportDirectory
            self.builtArtifactPath = builtArtifactPath
        }

        func acquireInstanceLock() throws -> Bool { true }

        func statusSnapshot() async throws -> CapabilityStatusSnapshot {
            let osData = Data("{\"layer\":\"stock\",\"overrideActive\":false}".utf8)
            return CapabilityStatusSnapshot(
                pid: getpid(),
                supportDir: supportDirectory.path,
                socketPath: socketPath ?? "",
                state: "running",
                on: true,
                running: true,
                ramAttached: true,
                emulatorPaired: true,
                emulatorOnline: true,
                physicalPhonePaired: false,
                repoPath: nil,
                osJSON: osData,
                glass: CapabilityGlassSnapshot(running: false, ready: false, port: 0, baseURL: nil, pid: nil)
            )
        }

        func osStatusJSON() async throws -> Data {
            Data("{\"layer\":\"stock\",\"overrideActive\":false}".utf8)
        }

        func captureScreenshotPNG(source: String) async throws -> Data {
            Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        }

        func readLogs(source: String, tail: Int) async throws -> CapabilityLogsSnapshot {
            CapabilityLogsSnapshot(source: source, path: "/tmp/mock.log", tail: tail, lines: ["ok"], text: "ok\n")
        }

        func listInitfs(base: String) async throws -> CapabilityInitfsSnapshot {
            CapabilityInitfsSnapshot(path: "/tmp/initfs.cpio", entries: [
                CapabilityInitfsEntry(path: "apps/home", size: 100, mode: 0o100755, isDirectory: false, isExecutable: true)
            ])
        }

        func listApps() async throws -> CapabilityAppsSnapshot {
            CapabilityAppsSnapshot(online: true, freeBytes: 1024 * 1024, pythonInstalled: true, apps: [], initfsApps: [])
        }

        func glassStatus() async throws -> CapabilityGlassSnapshot {
            CapabilityGlassSnapshot(running: false, ready: false, port: 0, baseURL: nil, pid: nil)
        }

        func execute(
            capability: CapabilityID,
            argumentsData: Data,
            context: CapabilityExecutionContext
        ) async throws -> CapabilityResponsePayload {
            switch capability {
            case .osBuildApp:
                let input = try JSONDecoder().decode(OSBuildAppInput.self, from: argumentsData)
                let delay: UInt64
                lock.lock()
                inBuildCount += 1
                maxConcurrentBuild = max(maxConcurrentBuild, inBuildCount)
                if inLifecycleCount > 0 { overlapBuildAndLifecycle = true }
                delay = slowBuildDelayNs
                let artifact = builtArtifactPath
                lock.unlock()

                try? await Task.sleep(nanoseconds: delay)

                lock.lock()
                inBuildCount -= 1
                lock.unlock()

                let out: [String: Any] = [
                    "ok": true,
                    "name": input.name,
                    "arch": input.arch,
                    "path": artifact,
                    "bytes": 4,
                    "seconds": 0.05,
                ]
                return .json(try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]))

            case .osInitfsPatch:
                let input = try JSONDecoder().decode(PatchInitfsInput.self, from: argumentsData)
                let delay: UInt64
                lock.lock()
                inLifecycleCount += 1
                maxConcurrentLifecycle = max(maxConcurrentLifecycle, inLifecycleCount)
                if inBuildCount > 0 { overlapBuildAndLifecycle = true }
                for item in input.set {
                    patchedAppsFromBuild.append(item.path)
                }
                delay = slowLifecycleDelayNs
                lock.unlock()

                try? await Task.sleep(nanoseconds: delay)

                lock.lock()
                inLifecycleCount -= 1
                lock.unlock()
                return .json(Data("{\"ok\":true,\"entryCount\":1,\"byteCount\":1024,\"rebooted\":true}".utf8))

            case .osReset, .start, .stop, .reboot, .hardReset:
                let delay: UInt64
                lock.lock()
                inLifecycleCount += 1
                maxConcurrentLifecycle = max(maxConcurrentLifecycle, inLifecycleCount)
                delay = slowLifecycleDelayNs
                lock.unlock()

                try? await Task.sleep(nanoseconds: delay)

                lock.lock()
                inLifecycleCount -= 1
                lock.unlock()
                return .json(Data("{\"ok\":true,\"rebooted\":false}".utf8))

            case .inputTap, .powerKey, .powerWake, .inputHome:
                lock.lock()
                inInputCount += 1
                maxConcurrentInput = max(maxConcurrentInput, inInputCount)
                lock.unlock()

                try? await Task.sleep(nanoseconds: 5_000_000)

                lock.lock()
                inInputCount -= 1
                lock.unlock()
                return .json(Data("{\"ok\":true}".utf8))

            default:
                return .json(Data("{\"ok\":true}".utf8))
            }
        }
    }

    private static func testLiveControlServerAndConcurrencyStress() async throws {
        let root = try makeTempDir(tag: "srv")
        defer { try? FileManager.default.removeItem(at: root) }

        let support = root.appendingPathComponent("support", isDirectory: true)
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        let builtArtifact = root.appendingPathComponent("home.bin")
        try Data([0x7F, 0x45, 0x4C, 0x46]).write(to: builtArtifact)

        let backend = MockBackend(supportDirectory: support, builtArtifactPath: builtArtifact.path)
        let coordinator = CapabilityCoordinator(backend: backend)

        // 1. Authenticated mode (default).
        EmulatorControlServer.shared.start(
            coordinator: coordinator,
            backend: backend,
            authRequired: true,
            contextProvider: {
                CapabilityExecutionContext(caller: .http, supportDirectory: support, isEmulatorTarget: true)
            }
        )
        defer { EmulatorControlServer.shared.stop() }

        guard let sockPath = EmulatorControlServer.shared.socketPath,
              let token = EmulatorControlServer.shared.currentAuthToken,
              let manifestPath = EmulatorControlServer.shared.manifestPath else {
            throw Failure(message: "Control server failed to start")
        }
        try check(FileManager.default.fileExists(atPath: manifestPath), "control.json must exist")
        let manifestData = try Data(contentsOf: URL(fileURLWithPath: manifestPath))
        let manifestObj = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any]
        try check(manifestObj?["authRequired"] as? Bool == true, "control.json authRequired mismatch")
        try check(manifestObj?["authToken"] as? String == token, "control.json authToken mismatch")

        // Missing & wrong tokens must return 403.
        let unauthCaps = try unixHTTP(socketPath: sockPath, method: "GET", path: "/v1/capabilities")
        try check(unauthCaps.status == 403, "Expected 403 without token, got \(unauthCaps.status)")
        let wrongCaps = try unixHTTP(socketPath: sockPath, method: "GET", path: "/v1/capabilities", headers: ["Authorization": "Bearer wrong"])
        try check(wrongCaps.status == 403, "Expected 403 with wrong token, got \(wrongCaps.status)")

        // Valid token returns 200 and full capabilities list.
        let okCaps = try unixHTTP(socketPath: sockPath, method: "GET", path: "/v1/capabilities", headers: ["Authorization": "Bearer \(token)"])
        try check(okCaps.status == 200, "Expected 200 on /v1/capabilities, got \(okCaps.status)")
        let capsJSON = try JSONSerialization.jsonObject(with: okCaps.body) as? [String: Any]
        let capsArr = capsJSON?["capabilities"] as? [[String: Any]]
        try check(capsArr?.count == CapabilityID.allCases.count, "HTTP /v1/capabilities count mismatch")

        // Audience check via coordinator: .emulatorBuilder must NOT execute os.build_app or disk.reset.
        var builderBlocked = false
        do {
            _ = try await coordinator.execute(
                capability: .osBuildApp,
                argumentsData: Data("{\"name\":\"home\"}".utf8),
                context: CapabilityExecutionContext(caller: .emulatorBuilder, supportDirectory: support, isEmulatorTarget: true)
            )
        } catch let err as CapabilityError {
            builderBlocked = (err.httpStatus == 403)
        }
        try check(builderBlocked, "emulatorBuilder must be forbidden from os.build_app")

        // Unified builder MUST be permitted to execute os.build_app, while still forbidden from disk.reset.
        let unifiedBuildRes = try await coordinator.execute(
            capability: .osBuildApp,
            argumentsData: Data("{\"name\":\"home\",\"arch\":\"aarch64\",\"patchInitfs\":false,\"reboot\":false}".utf8),
            context: CapabilityExecutionContext(caller: .unifiedBuilder, supportDirectory: support, isEmulatorTarget: true)
        )
        if case .json = unifiedBuildRes {
            // Expected JSON result
        } else {
            throw Failure(message: "unifiedBuilder os.build_app must return JSON")
        }
        var unifiedDiskResetBlocked = false
        do {
            _ = try await coordinator.execute(
                capability: .diskReset,
                argumentsData: Data("{\"confirm\":true}".utf8),
                context: CapabilityExecutionContext(caller: .unifiedBuilder, supportDirectory: support, isEmulatorTarget: true)
            )
        } catch let err as CapabilityError {
            unifiedDiskResetBlocked = (err.httpStatus == 403)
        }
        try check(unifiedDiskResetBlocked, "unifiedBuilder must still be forbidden from disk.reset")

        // Physical target check via coordinator.
        var physicalBlocked = false
        do {
            _ = try await coordinator.execute(
                capability: .status,
                context: CapabilityExecutionContext(caller: .macChat, supportDirectory: support, isEmulatorTarget: false)
            )
        } catch let err as CapabilityError {
            physicalBlocked = (err.httpStatus == 403)
        }
        try check(physicalBlocked, "Emulator capability must reject isEmulatorTarget == false")

        // Two-phase os.build_app: phase 1 (buildLane) releases before phase 2 (lifecycleLane).
        let buildAppBody = Data("{\"name\":\"home\",\"arch\":\"aarch64\",\"patchInitfs\":true,\"reboot\":true}".utf8)
        let buildResp = try unixHTTP(
            socketPath: sockPath,
            method: "POST",
            path: "/v1/os/build-app",
            headers: ["Authorization": "Bearer \(token)"],
            body: buildAppBody
        )
        try check(buildResp.status == 200, "Expected 200 on /v1/os/build-app, got \(buildResp.status)")
        let buildObj = try JSONSerialization.jsonObject(with: buildResp.body) as? [String: Any]
        try check(buildObj?["patched"] as? Bool == true, "Expected patched=true")
        try check(buildObj?["rebooted"] as? Bool == true, "Expected rebooted=true")
        try check(!backend.overlapBuildAndLifecycle, "buildLane and lifecycleLane must NEVER overlap")
        try check(backend.patchedAppsFromBuild == ["apps/home"], "Phase 2 must patch apps/home")

        // 32-client concurrent stress test: slow 250ms build + lifecycle MUST NOT stall /v1/status!
        backend.slowBuildDelayNs = 250_000_000
        backend.slowLifecycleDelayNs = 250_000_000

        let statusLatenciesMs: [Double] = try await withThrowingTaskGroup(of: (String, Int, Double).self) { group in
            // 2 slow build requests & 2 slow lifecycle requests
            for _ in 0..<2 {
                group.addTask {
                    let t0 = DispatchTime.now().uptimeNanoseconds
                    let resp = try unixHTTP(
                        socketPath: sockPath,
                        method: "POST",
                        path: "/v1/os/build-app",
                        headers: ["Authorization": "Bearer \(token)"],
                        body: Data("{\"name\":\"home\",\"patchInitfs\":false}".utf8)
                    )
                    let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
                    return ("build", resp.status, ms)
                }
                group.addTask {
                    let t0 = DispatchTime.now().uptimeNanoseconds
                    let resp = try unixHTTP(
                        socketPath: sockPath,
                        method: "POST",
                        path: "/v1/os/reset",
                        headers: ["Authorization": "Bearer \(token)"],
                        body: Data("{\"reboot\":false}".utf8)
                    )
                    let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
                    return ("lifecycle", resp.status, ms)
                }
            }
            // Brief 20ms head start so slow lanes are actively occupied, then blast 32 concurrent clients!
            try await Task.sleep(nanoseconds: 20_000_000)

            for i in 0..<32 {
                if i % 2 == 0 {
                    group.addTask {
                        let t0 = DispatchTime.now().uptimeNanoseconds
                        let resp = try unixHTTP(
                            socketPath: sockPath,
                            method: "GET",
                            path: "/v1/status",
                            headers: ["X-Violet-Control-Token": token]
                        )
                        let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
                        return ("status", resp.status, ms)
                    }
                } else {
                    group.addTask {
                        let t0 = DispatchTime.now().uptimeNanoseconds
                        let resp = try unixHTTP(
                            socketPath: sockPath,
                            method: "POST",
                            path: "/v1/input/tap",
                            headers: ["Authorization": "Bearer \(token)"],
                            body: Data("{\"x\":100,\"y\":200}".utf8)
                        )
                        let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
                        return ("input", resp.status, ms)
                    }
                }
            }

            var fastLatencies: [Double] = []
            for try await (kind, status, ms) in group {
                try check(status == 200, "Concurrent \(kind) request returned status \(status)")
                if kind == "status" {
                    fastLatencies.append(ms)
                }
            }
            return fastLatencies
        }

        let maxStatusMs = statusLatenciesMs.max() ?? 0
        try check(maxStatusMs < 150.0, "Fast /v1/status stalled behind slow lanes! max=\(maxStatusMs)ms")
        try check(backend.maxConcurrentBuild <= 1, "buildLane allowed concurrent execution: \(backend.maxConcurrentBuild)")
        try check(backend.maxConcurrentLifecycle <= 1, "lifecycleLane allowed concurrent execution: \(backend.maxConcurrentLifecycle)")
        try check(backend.maxConcurrentInput <= 1, "inputPowerLane allowed concurrent execution: \(backend.maxConcurrentInput)")

        EmulatorControlServer.shared.stop()

        // 2. Test explicit authRequired=false (opt-out mode).
        EmulatorControlServer.shared.start(
            coordinator: coordinator,
            backend: backend,
            authRequired: false,
            contextProvider: {
                CapabilityExecutionContext(caller: .http, supportDirectory: support, isEmulatorTarget: true)
            }
        )
        guard let sock2 = EmulatorControlServer.shared.socketPath else {
            throw Failure(message: "Failed to restart server with authRequired=false")
        }
        let noAuthResp = try unixHTTP(socketPath: sock2, method: "GET", path: "/v1/status")
        try check(noAuthResp.status == 200, "Expected 200 when authRequired=false, got \(noAuthResp.status)")
        let badTokEvenNoAuth = try unixHTTP(socketPath: sock2, method: "GET", path: "/v1/status", headers: ["Authorization": "Bearer wrong"])
        try check(badTokEvenNoAuth.status == 403, "Wrong token must still return 403 even when authRequired=false")
        EmulatorControlServer.shared.stop()
    }

    // MARK: - 4. RAMInspector, OSStore & BuyViolet Isolation

    private static func testRAMInspectorOSStoreAndBuyVioletIsolation() throws {
        let root = try makeTempDir(tag: "ram-os")
        defer { try? FileManager.default.removeItem(at: root) }

        // A. EmulatorRAMInspector concurrent drainRuntimeLog + rotation.
        let ramURL = root.appendingPathComponent("guest.ram")
        let ramFD = Darwin.open(ramURL.path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        try check(ramFD >= 0, "Failed to create synthetic guest.ram")
        try check(ftruncate(ramFD, EmulatorRAMInspector.ramSize) == 0, "ftruncate failed")

        let mappedOLOG = Darwin.mmap(nil, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ramFD, EmulatorRAMInspector.ologOffset)
        Darwin.close(ramFD)
        guard let mappedOLOG, mappedOLOG != MAP_FAILED else {
            throw Failure(message: "mmap OLOG failed")
        }
        defer { Darwin.munmap(mappedOLOG, 4096) }

        let words = mappedOLOG.assumingMemoryBound(to: UInt32.self)
        words[0] = EmulatorRAMInspector.ologMagic.littleEndian
        let msg = Array("hello-olog-line\n".utf8)
        let ring = mappedOLOG.advanced(by: 8).assumingMemoryBound(to: UInt8.self)
        for (i, b) in msg.enumerated() { ring[i] = b }
        words[1] = UInt32(msg.count).littleEndian

        let inspector = EmulatorRAMInspector()
        try check(inspector.attach(ramURL: ramURL), "RAMInspector failed to attach")
        let logURL = root.appendingPathComponent("runtime.log")
        let q = DispatchQueue(label: "test.olog.concurrent", attributes: .concurrent)
        let grp = DispatchGroup()
        for _ in 0..<12 {
            grp.enter()
            q.async {
                _ = inspector.drainRuntimeLog(to: logURL, maxLogBytes: 128)
                grp.leave()
            }
        }
        grp.wait()
        let logData = try Data(contentsOf: logURL)
        try check(String(decoding: logData, as: UTF8.self).contains("hello-olog-line"), "OLOG drain missing log content")
        inspector.detach()

        // B. EmulatorOSStore stat cache + boot-state pre-swap + RENAME_SWAP rollback.
        let bundledDir = root.appendingPathComponent("bundled", isDirectory: true)
        try FileManager.default.createDirectory(at: bundledDir, withIntermediateDirectories: true)
        let stockQemu = bundledDir.appendingPathComponent("qemu-system-aarch64")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: stockQemu)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stockQemu.path)
        let stockImg = bundledDir.appendingPathComponent("qemu64.bin")
        try Data(repeating: 0xAA, count: 4096).write(to: stockImg)
        let stockInitfs = bundledDir.appendingPathComponent("initfs.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: Data("home-stock".utf8))
        ], to: stockInitfs)
        let stockPlan = BundledEmulatorManifest(
            schemaVersion: 1,
            arch: "aarch64",
            qemuBinary: "qemu-system-aarch64",
            qemuShareDir: nil,
            imageDir: ".",
            imagePlan: "qemu64.json",
            initfs: "initfs.cpio",
            machine: "virt",
            cpu: "cortex-a53",
            cores: 2,
            memory: "1G",
            version: "1.0.0",
            sha256: nil
        )
        let imgPlan = EmulatorImagePlan(image: "qemu64.bin", load: 0x4000_0000, entry: 0x4000_0000)
        try JSONEncoder().encode(stockPlan).write(to: bundledDir.appendingPathComponent("manifest.json"))
        try JSONEncoder().encode(imgPlan).write(to: bundledDir.appendingPathComponent("qemu64.json"))
        let bundled = try BundledEmulatorSource.load(from: bundledDir)

        let storeSupport = root.appendingPathComponent("store-support", isDirectory: true)
        let store = EmulatorOSStore(supportDirectory: storeSupport)

        let v1Initfs = root.appendingPathComponent("v1.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: Data("home-v1".utf8))
        ], to: v1Initfs)
        let s1 = try store.applyOverride(initfsSource: v1Initfs, description: "v1", bundled: bundled)
        try check(s1.layer == .override && s1.overrideActive, "First override must activate")
        try check(s1.bootState.pendingVerify && !s1.bootState.verified && s1.bootState.pendingDigest != nil, "v1 must be pendingVerify")
        store.recordBootHealthy()

        let v2Initfs = root.appendingPathComponent("v2.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: Data("home-v2".utf8))
        ], to: v2Initfs)
        let s2 = try store.applyOverride(initfsSource: v2Initfs, description: "v2", bundled: bundled)
        try check(s2.hasPreviousOverride, "Second override must keep v1 in previous/")
        try check(s2.bootState.pendingDigest != s1.bootState.pendingDigest, "pendingDigest must update for v2")
        let s2Cached = store.status(bundled: bundled)
        try check(s2Cached.activeInitfsSha256 == s2.activeInitfsSha256, "Stat cache digest mismatch")

        // Fail v2 twice -> RENAME_SWAP rollback to v1!
        let rev1 = store.recordBootFailure(reason: "panic-1", maxAttempts: 2)
        try check(!rev1, "Attempt 1 must not rollback when maxAttempts=2")
        let rev2 = store.recordBootFailure(reason: "panic-2", maxAttempts: 2)
        try check(rev2, "Attempt 2 must trigger rollback")
        let postRollback = store.status(bundled: bundled)
        try check(postRollback.overrideActive, "Rollback must restore v1 override")
        try check(postRollback.activeInitfsSha256 == s1.activeInitfsSha256, "Rollback must restore v1 digest")

        // C. Physical phone named "emulator" on production relay must NOT be treated as emulator.
        let physNamedEmu = PairedPhone(
            key: String(repeating: "f", count: 64),
            name: "emulator",
            relay: Store.productionRelay
        )
        try check(!physNamedEmu.isEmulator, "Physical phone named 'emulator' must have isEmulator == false")
        try check(!BuyVioletVisibility.shouldShow(phones: [physNamedEmu]), "Physical phone named 'emulator' must hide Buy Violet")
    }

    // MARK: - Minimal Unix Domain Socket HTTP/1.1 Client

    private static func unixHTTP(
        socketPath: String,
        method: String,
        path: String,
        headers: [String: String] = [:],
        body: Data? = nil
    ) throws -> (status: Int, body: Data) {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw Failure(message: "socket() failed: errno=\(errno)")
        }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw Failure(message: "Socket path too long: \(socketPath)")
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() { raw[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            throw Failure(message: "connect(\(socketPath)) failed: errno=\(errno)")
        }

        var head = "\(method) \(path) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        for (k, v) in headers {
            head += "\(k): \(v)\r\n"
        }
        if let body {
            head += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n"
        }
        head += "\r\n"
        var reqData = Data(head.utf8)
        if let body { reqData.append(body) }

        try reqData.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if n > 0 { sent += n }
                else if n < 0 && errno == EINTR { continue }
                else { throw Failure(message: "send() failed: errno=\(errno)") }
            }
        }

        var responseData = Data()
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n > 0 {
                responseData.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw Failure(message: "recv() failed: errno=\(errno)")
            }
        }

        let sep = Data("\r\n\r\n".utf8)
        guard let range = responseData.range(of: sep) else {
            throw Failure(message: "Invalid HTTP response from \(method) \(path)")
        }
        let headerStr = String(decoding: responseData[..<range.lowerBound], as: UTF8.self)
        let bodyData = Data(responseData[range.upperBound...])
        let statusParts = (headerStr.components(separatedBy: "\r\n").first ?? "").split(separator: " ")
        guard statusParts.count >= 2, let status = Int(statusParts[1]) else {
            throw Failure(message: "Missing HTTP status line: \(headerStr)")
        }
        return (status, bodyData)
    }
}
