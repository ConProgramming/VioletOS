// Adversarial & integration host tests for VioletOS emulator control:
// 1. EmulatorCPIO & EmulatorVBDL1 (round-trip patch, traversal/size guards, AArch64 ELF checks, vbundle.py byte parity)
// 2. EmulatorOSStore (precedence, VBM1 apps-bound check, applyOverride, boot watchdog, resetOS, factoryResetDisk)
// 3. EmulatorProcessGuard + real emulator-supervisor SIGKILL survival (POSIX fcntl disk lock release & orphan safety)
// 4. EmulatorRAMInspector (CMPS, DIRT framebuffer PNG, OLOG wraparound drain, power page) + AgentIsolation + VioletGlass --port 0
import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import ImageIO
import UniformTypeIdentifiers

@main
enum EmulatorControlHost {
    static func main() throws {
        try testCPIOAndVBDL1()
        try testOSStoreLifecycle()
        try testProcessGuardAndSupervisorSIGKILL()
        try testRAMInspectorAgentIsolationAndVioletGlass()
        try testEmulatorShmRing()
        try testHotSwapProtocolAndPersistence()
        print("EmulatorControlHost: all tests passed")
    }

    // MARK: - Assertions & Helpers

    private struct AssertionFailure: Error, CustomStringConvertible {
        let message: String
        var description: String { message }
    }

    private static func check(
        _ condition: @autoclosure () throws -> Bool,
        _ message: @autoclosure () -> String,
        file: StaticString = #file,
        line: UInt = #line
    ) throws {
        if !(try condition()) {
            throw AssertionFailure(message: "\(file):\(line): assertion failed: \(message())")
        }
    }

    private static func checkThrows(
        _ message: String,
        file: StaticString = #file,
        line: UInt = #line,
        _ body: () throws -> Void
    ) throws {
        do {
            try body()
        } catch {
            return
        }
        throw AssertionFailure(message: "\(file):\(line): expected error: \(message)")
    }

    private static func makeTempDir(tag: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("violet-emu-ctl-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private static func makeWritableRecursively(_ url: URL) {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(at: url, includingPropertiesForKeys: [.isDirectoryKey]) else { return }
        for case let item as URL in enumerator {
            let isDir = (try? item.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
            try? fm.setAttributes([.posixPermissions: isDir ? 0o755 : 0o644], ofItemAtPath: item.path)
        }
        try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    private static func putLE16(_ data: inout Data, at offset: Int, _ v: UInt16) {
        data[offset] = UInt8(v & 0xFF)
        data[offset + 1] = UInt8((v >> 8) & 0xFF)
    }

    private static func putLE32(_ data: inout Data, at offset: Int, _ v: UInt32) {
        data[offset] = UInt8(v & 0xFF)
        data[offset + 1] = UInt8((v >> 8) & 0xFF)
        data[offset + 2] = UInt8((v >> 16) & 0xFF)
        data[offset + 3] = UInt8((v >> 24) & 0xFF)
    }

    private static func putLE64(_ data: inout Data, at offset: Int, _ v: UInt64) {
        for i in 0..<8 {
            data[offset + i] = UInt8((v >> (i * 8)) & 0xFF)
        }
    }

    /// Build a minimal valid ELF64 file with configurable machine, type, and PT_LOAD flags.
    private static func makeTestELF(
        eType: UInt16 = 3,      // ET_DYN (PIE)
        eMachine: UInt16 = 183, // EM_AARCH64
        seg0Flags: UInt32 = 5,  // PF_R | PF_X
        seg1Flags: UInt32 = 6   // PF_R | PF_W
    ) -> Data {
        let ehdrSize = 64
        let phdrSize = 56
        let phnum = 2
        let hdrEnd = ehdrSize + phdrSize * phnum
        let totalSize = 4096
        var d = Data(count: totalSize)
        // e_ident
        d[0] = 0x7F; d[1] = 0x45; d[2] = 0x4C; d[3] = 0x46
        d[4] = 2 // ELFCLASS64
        d[5] = 1 // ELFDATA2LSB
        d[6] = 1 // EV_CURRENT
        putLE16(&d, at: 16, eType)
        putLE16(&d, at: 18, eMachine)
        putLE32(&d, at: 20, 1) // e_version
        putLE64(&d, at: 24, UInt64(hdrEnd)) // e_entry
        putLE64(&d, at: 32, UInt64(ehdrSize)) // e_phoff
        putLE16(&d, at: 52, UInt16(ehdrSize)) // e_ehsize
        putLE16(&d, at: 54, UInt16(phdrSize)) // e_phentsize
        putLE16(&d, at: 56, UInt16(phnum)) // e_phnum

        // PHDR 0: PT_LOAD (1)
        let p0 = ehdrSize
        putLE32(&d, at: p0 + 0, 1) // p_type = PT_LOAD
        putLE32(&d, at: p0 + 4, seg0Flags)
        putLE64(&d, at: p0 + 8, 0) // p_offset
        putLE64(&d, at: p0 + 16, 0) // p_vaddr
        putLE64(&d, at: p0 + 24, 0) // p_paddr
        putLE64(&d, at: p0 + 32, 0x800) // p_filesz
        putLE64(&d, at: p0 + 40, 0x800) // p_memsz
        putLE64(&d, at: p0 + 48, 0x1000) // p_align

        // PHDR 1: PT_LOAD (1)
        let p1 = ehdrSize + phdrSize
        putLE32(&d, at: p1 + 0, 1)
        putLE32(&d, at: p1 + 4, seg1Flags)
        putLE64(&d, at: p1 + 8, 0x800)
        putLE64(&d, at: p1 + 16, 0x1800)
        putLE64(&d, at: p1 + 24, 0x1800)
        putLE64(&d, at: p1 + 32, 0x400)
        putLE64(&d, at: p1 + 40, 0x800)
        putLE64(&d, at: p1 + 48, 0x1000)
        return d
    }

    private static func runTool(
        executable: String,
        arguments: [String],
        cwd: URL? = nil,
        environment: [String: String]? = nil
    ) throws -> (status: Int32, stdout: String, stderr: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        if let cwd { p.currentDirectoryURL = cwd }
        if let environment { p.environment = environment }
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        try p.run()
        p.waitUntilExit()
        let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (p.terminationStatus, out, err)
    }

    private static func repoRoot() -> URL {
        URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
    }

    private static func makeMockVBM1Trailer(
        appsBound: Bool,
        appsDigest: Data = Data(repeating: 0xAA, count: 32),
        appsLen: UInt32 = 4096
    ) -> Data {
        var blob = Data(count: 192)
        blob.replaceSubrange(0..<4, with: Data("VBM1".utf8))
        putLE32(&blob, at: 4, 2) // keyID
        putLE32(&blob, at: 8, 1) // version
        blob.replaceSubrange(12..<16, with: Data("qemu".utf8))
        putLE32(&blob, at: 16, 4096) // kernelLen
        putLE32(&blob, at: 20, 4096) // rootLen
        putLE32(&blob, at: 24, appsBound ? appsLen : 0) // appsLen
        putLE32(&blob, at: 28, appsBound ? 1 : 0) // flags
        blob.replaceSubrange(32..<64, with: Data(repeating: 0x11, count: 32))
        blob.replaceSubrange(64..<96, with: Data(repeating: 0x22, count: 32))
        blob.replaceSubrange(96..<128, with: appsBound ? appsDigest : Data(count: 32))
        return blob
    }

    private static func createSourceTree(
        at root: URL,
        version: String,
        kernelBytes: Data,
        initfsURL: URL? = nil,
        rollbackFloor: Int = 7,
        qemuMarker: String = "qemu-marker",
        withSupervisor: Bool = true
    ) throws -> BundledEmulatorSource {
        let fm = FileManager.default
        let imageDir = root.appendingPathComponent("image", isDirectory: true)
        let shareDir = root.appendingPathComponent("share/qemu", isDirectory: true)
        let binDir = root.appendingPathComponent("bin", isDirectory: true)
        try fm.createDirectory(at: imageDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: shareDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: binDir, withIntermediateDirectories: true)

        let qemuBin = binDir.appendingPathComponent("qemu-system-aarch64")
        try Data("#!/bin/sh\n# \(qemuMarker)\nexit 0\n".utf8).write(to: qemuBin)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: qemuBin.path)

        if withSupervisor {
            let supBin = root.appendingPathComponent("emulator-supervisor")
            try Data("#!/bin/sh\nexit 0\n".utf8).write(to: supBin)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: supBin.path)
        }

        let kernelURL = imageDir.appendingPathComponent("qemu64.bin")
        try kernelBytes.write(to: kernelURL)

        let initfsDest = imageDir.appendingPathComponent("initfs.cpio")
        if let initfsURL {
            try Data(contentsOf: initfsURL).write(to: initfsDest)
        } else {
            let elf = makeTestELF()
            try EmulatorCPIO.write(entries: [
                CPIOEntry(path: "apps/home", mode: 0o100755, data: elf, mtime: 0, isDirectory: false),
                CPIOEntry(path: "apps/.home", mode: 0o100644, data: Data("home\tHome\n".utf8), mtime: 0, isDirectory: false),
            ], to: initfsDest)
        }

        try Data("\(rollbackFloor)\n".utf8).write(to: imageDir.appendingPathComponent("rollback-floor"))
        let plan = EmulatorImagePlan(board: "qemu64", image: "qemu64.bin", load: 0x4800_0000, entry: 0x4800_0000, cores: 4)
        try JSONEncoder().encode(plan).write(to: imageDir.appendingPathComponent("qemu64.json"))

        let manifest = BundledEmulatorManifest(
            schemaVersion: 1,
            arch: "aarch64",
            qemuBinary: "bin/qemu-system-aarch64",
            qemuShareDir: "share/qemu",
            imageDir: "image",
            imagePlan: "image/qemu64.json",
            initfs: "image/initfs.cpio",
            machine: "virt,gic-version=3",
            cpu: "cortex-a53",
            cores: 4,
            memory: "1G",
            version: version,
            sha256: nil
        )
        try JSONEncoder().encode(manifest).write(to: root.appendingPathComponent("manifest.json"))

        guard let src = BundledEmulatorSource.discover(bundleResourceURL: root, environment: [:]) else {
            // Note: BundledEmulatorSource.discover looks for Emulator/manifest.json inside bundleResourceURL,
            // so construct directly when creating standalone root directory too.
            return BundledEmulatorSource(
                root: root,
                manifest: manifest,
                plan: plan,
                qemuBinary: qemuBin,
                qemuShareDir: shareDir,
                imageBinary: kernelURL,
                initfs: initfsDest,
                rollbackFloor: rollbackFloor
            )
        }
        return src
    }

    // MARK: - 1. EmulatorCPIO & EmulatorVBDL1

    private static func testCPIOAndVBDL1() throws {
        let tmp = try makeTempDir(tag: "cpio")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let validELF = makeTestELF()
        let scriptData = Data("#!/bin/violet-script\necho hi\n".utf8)
        let baseURL = tmp.appendingPathComponent("base.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: validELF, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/launcher", mode: 0o100755, data: scriptData, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/.home", mode: 0o100644, data: Data("home\tHome\n".utf8), mtime: 0, isDirectory: false),
        ], to: baseURL)

        let validated = try EmulatorCPIO.validateArchive(at: baseURL)
        try check(validated.entryCount >= 4, "expected directory + files in validated archive")
        let readBack = try EmulatorCPIO.readEntries(from: baseURL)
        try check(readBack.contains { $0.path == "apps/home" && $0.data == validELF }, "apps/home round-trip mismatch")
        try check(readBack.contains { $0.path == "apps/launcher" && $0.data == scriptData }, "shebang script round-trip mismatch")

        // Patch archive: update apps/home, add apps/custom, remove apps/launcher, set homeTitles.
        var patchedELF = validELF
        patchedELF[validELF.count - 1] = 0x42
        let patchedURL = tmp.appendingPathComponent("patched.cpio")
        let op = EmulatorCPIO.PatchOperation(
            setFiles: [
                (path: "apps/home", data: patchedELF, mode: 0o100755),
                (path: "apps/custom", data: validELF, mode: 0o100755),
            ],
            removePaths: ["apps/launcher"],
            homeTitles: ["custom": "Custom App"]
        )
        let patchedInfo = try EmulatorCPIO.patch(
            baseURL: baseURL,
            outputURL: patchedURL,
            operation: op,
            validateELFs: true
        )
        try check(patchedInfo.entryCount > 0 && patchedInfo.byteCount > 0, "patched summary should be non-empty")
        let patchedEntries = try EmulatorCPIO.readEntries(from: patchedURL)
        try check(patchedEntries.contains { $0.path == "apps/home" && $0.data == patchedELF }, "patched apps/home mismatch")
        try check(patchedEntries.contains { $0.path == "apps/custom" && $0.data == validELF }, "added apps/custom missing")
        try check(!patchedEntries.contains { $0.path == "apps/launcher" }, "removed apps/launcher still present")
        let homeCatalogEntry = patchedEntries.first { $0.path == "apps/.home" }
        let homeCatalogText = homeCatalogEntry.flatMap { String(data: $0.data, encoding: .utf8) } ?? ""
        try check(homeCatalogText.contains("custom\tCustom App"), "apps/.home missing Custom App: \(homeCatalogText)")
        try check(!homeCatalogText.contains("launcher\t"), "removed apps/launcher must be pruned from apps/.home")

        // Adversarial path traversal rejections
        for badPath in ["../etc/passwd", "apps/../../evil", "a/./b", "/leading/slash", "apps/.."] {
            try checkThrows("traversal path \(badPath) must be rejected") {
                let badURL = tmp.appendingPathComponent("bad-\(UUID().uuidString).cpio")
                _ = try EmulatorCPIO.patch(
                    baseURL: baseURL,
                    outputURL: badURL,
                    operation: EmulatorCPIO.PatchOperation(setFiles: [(path: badPath, data: validELF, mode: 0o100755)], removePaths: [], homeTitles: [:]),
                    validateELFs: false
                )
            }
        }

        // Max archive limit guard (> 0x0600_0000 = 96 MiB)
        try check(EmulatorCPIO.maxArchiveBytes == 0x0600_0000, "unexpected maxArchiveBytes")
        let hugeURL = tmp.appendingPathComponent("huge.cpio")
        FileManager.default.createFile(atPath: hugeURL.path, contents: nil)
        let hugeFD = Darwin.open(hugeURL.path, O_RDWR)
        try check(hugeFD >= 0, "failed creating sparse huge.cpio")
        defer { Darwin.close(hugeFD) }
        try check(Darwin.ftruncate(hugeFD, off_t(EmulatorCPIO.maxArchiveBytes + 4096)) == 0, "ftruncate huge.cpio failed")
        try checkThrows("oversized archive > 0x0600_0000 must fail") {
            _ = try EmulatorCPIO.validateArchive(at: hugeURL)
        }

        // ELF validation checks
        try EmulatorCPIO.validateAArch64ELF(validELF)
        try EmulatorCPIO.validateAArch64ELF(scriptData) // #! script allowed
        try EmulatorCPIO.validateAArch64ELF(Data("font-or-manifest-data".utf8)) // non-ELF assets allowed
        try checkThrows("truncated ELF header must fail") {
            try EmulatorCPIO.validateAArch64ELF(Data([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]))
        }
        try checkThrows("ELF32 binary must fail") {
            var elf32 = validELF
            elf32[4] = 1
            try EmulatorCPIO.validateAArch64ELF(elf32)
        }
        try checkThrows("x86_64 ELF must fail") {
            try EmulatorCPIO.validateAArch64ELF(makeTestELF(eMachine: 62))
        }
        try checkThrows("non-PIE ET_EXEC ELF must fail") {
            try EmulatorCPIO.validateAArch64ELF(makeTestELF(eType: 2))
        }
        try checkThrows("W^X PF_W|PF_X ELF must fail") {
            try EmulatorCPIO.validateAArch64ELF(makeTestELF(seg0Flags: 7))
        }

        // VBDL1 parity vs tools/vbundle.py
        let vbdlPayload = validELF + Data("EXTRA_PAYLOAD_BYTES".utf8)
        let manifestText = "name=demo\ncaps=1\n"
        let swiftVBDL = try EmulatorVBDL1.packSingleApp(name: "demo", binaryData: vbdlPayload, manifestText: manifestText)

        let pySrcDir = tmp.appendingPathComponent("vbdl-src", isDirectory: true)
        let pyBinDir = pySrcDir.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: pyBinDir, withIntermediateDirectories: true)
        let pyEntry = pyBinDir.appendingPathComponent("demo")
        try vbdlPayload.write(to: pyEntry)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: pyEntry.path)
        let pyManifest = tmp.appendingPathComponent("manifest.txt")
        try Data(manifestText.utf8).write(to: pyManifest)
        let pyOut = tmp.appendingPathComponent("demo.vbdl")

        let res = try runTool(
            executable: "/usr/bin/env",
            arguments: ["python3", "tools/vbundle.py", "--dir", pySrcDir.path, "--entry", "bin/demo", "--manifest", pyManifest.path, "-o", pyOut.path],
            cwd: repoRoot()
        )
        try check(res.status == 0, "tools/vbundle.py failed: \(res.stderr)\n\(res.stdout)")
        let pyVBDL = try Data(contentsOf: pyOut)
        try check(swiftVBDL == pyVBDL, "EmulatorVBDL1.packSingleApp diverged from tools/vbundle.py (swift=\(swiftVBDL.count)B python=\(pyVBDL.count)B)")

        // stripVMF1Trailer check
        var withVMF1 = validELF
        let mBytes = Array(manifestText.utf8)
        withVMF1.append(contentsOf: mBytes)
        withVMF1.append(UInt8(mBytes.count & 0xFF))
        withVMF1.append(UInt8((mBytes.count >> 8) & 0xFF))
        withVMF1.append(contentsOf: Data("VMF1".utf8))
        let stripped = EmulatorVBDL1.stripVMF1Trailer(withVMF1)
        try check(stripped.program == validELF, "stripVMF1Trailer program mismatch")
        try check(stripped.manifest == manifestText, "stripVMF1Trailer manifest mismatch")
    }

    // MARK: - 2. EmulatorOSStore Precedence, VBM1 & Boot Watchdog

    private static func testOSStoreLifecycle() throws {
        let tmp = try makeTempDir(tag: "osstore")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let support = tmp.appendingPathComponent("support", isDirectory: true)
        let bundledRoot = tmp.appendingPathComponent("App.app/Contents/Resources/Emulator", isDirectory: true)
        let envDir = tmp.appendingPathComponent("env-root", isDirectory: true)
        let chosenDir = tmp.appendingPathComponent("chosen-root", isDirectory: true)
        let checkoutDir = tmp.appendingPathComponent("checkout-root", isDirectory: true)

        let bundledSource = try createSourceTree(
            at: bundledRoot,
            version: "stock-1.0",
            kernelBytes: Data("K1".utf8) + makeMockVBM1Trailer(appsBound: false),
            rollbackFloor: 7,
            qemuMarker: "bundled"
        )
        _ = try createSourceTree(
            at: envDir,
            version: "env-1.0",
            kernelBytes: Data("KE".utf8) + makeMockVBM1Trailer(appsBound: false),
            qemuMarker: "env"
        )
        _ = try createSourceTree(
            at: chosenDir,
            version: "chosen-1.0",
            kernelBytes: Data("KC".utf8) + makeMockVBM1Trailer(appsBound: false),
            qemuMarker: "chosen"
        )
        _ = try createSourceTree(
            at: checkoutDir,
            version: "checkout-1.0",
            kernelBytes: Data("KL".utf8) + makeMockVBM1Trailer(appsBound: false),
            qemuMarker: "checkout"
        )

        let store = EmulatorOSStore(supportDirectory: support)

        // Precedence without override: env > chosen > stock > localCheckout
        let rEnv = store.resolve(bundled: bundledSource, envRoot: envDir, chosenRoot: chosenDir, localCheckout: checkoutDir)
        try check(rEnv?.manifest.version == "env-1.0" && rEnv?.layer == .checkout, "envRoot must take highest precedence")
        let rChosen = store.resolve(bundled: bundledSource, envRoot: nil, chosenRoot: chosenDir, localCheckout: checkoutDir)
        try check(rChosen?.manifest.version == "chosen-1.0" && rChosen?.layer == .checkout, "chosenRoot must beat bundled stock")
        let rStock = store.resolve(bundled: bundledSource, envRoot: nil, chosenRoot: nil, localCheckout: checkoutDir)
        try check(rStock?.manifest.version == "stock-1.0" && rStock?.layer == .stock, "bundled stock must beat localCheckout")
        let rCheckout = store.resolve(bundled: nil, envRoot: nil, chosenRoot: nil, localCheckout: checkoutDir)
        try check(rCheckout?.manifest.version == "checkout-1.0" && rCheckout?.layer == .checkout, "localCheckout fallback failed")

        // VBM1 APPS_BOUND mismatch rejection
        let boundKernelURL = tmp.appendingPathComponent("bound-qemu64.bin")
        try (Data("KB".utf8) + makeMockVBM1Trailer(appsBound: true, appsDigest: Data(repeating: 0xAB, count: 32))).write(to: boundKernelURL)
        let wrongInitfsURL = tmp.appendingPathComponent("wrong-initfs.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/other", mode: 0o100755, data: makeTestELF(), mtime: 0, isDirectory: false),
        ], to: wrongInitfsURL)
        try checkThrows("APPS_BOUND image with non-matching initfs must fail") {
            _ = try store.applyOverride(
                initfsSource: wrongInitfsURL,
                imageSource: boundKernelURL,
                description: "bad-bound",
                bundled: bundledSource
            )
        }

        // Valid override replaces stock cleanly + keeps bundled qemu binary
        let customELF = makeTestELF()
        let customInitfsV1 = tmp.appendingPathComponent("initfs-v1.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: customELF, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/v1", mode: 0o100644, data: Data("v1".utf8), mtime: 0, isDirectory: false),
        ], to: customInitfsV1)
        let st1 = try store.applyOverride(
            initfsSource: customInitfsV1,
            description: "custom-v1",
            bundled: bundledSource
        )
        try check(st1.layer == .override && st1.overrideActive, "applyOverride should activate override layer")
        let rOverride = store.resolve(bundled: bundledSource, envRoot: nil, chosenRoot: nil, localCheckout: checkoutDir)
        try check(rOverride?.layer == .override, "override must beat bundled stock and localCheckout")
        try check(rOverride?.qemuBinary == bundledSource.qemuBinary, "override must still execute bundled signed QEMU")

        // Second override populates previous/
        let customInitfsV2 = tmp.appendingPathComponent("initfs-v2.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: customELF, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/v2", mode: 0o100644, data: Data("v2".utf8), mtime: 0, isDirectory: false),
        ], to: customInitfsV2)
        let st2 = try store.applyOverride(initfsSource: customInitfsV2, description: "custom-v2", bundled: bundledSource)
        try check(st2.hasPreviousOverride, "second override should move v1 to previous/")

        // Boot watchdog: attempt 1 failure stays on override; attempt 2 rolls back v2 -> previous (v1)
        store.recordBootLaunch(layer: .override)
        let fellBack1 = store.recordBootFailure(reason: "early panic 1", serialTail: "panic1", maxAttempts: 2)
        try check(!fellBack1, "attempt 1 must not trigger auto-rollback yet")
        try check(store.resolve(bundled: bundledSource, envRoot: nil, chosenRoot: nil, localCheckout: nil)?.layer == .override, "layer should remain override after 1 failure")

        store.recordBootLaunch(layer: .override)
        let fellBack2 = store.recordBootFailure(reason: "early panic 2", serialTail: "panic2", maxAttempts: 2)
        try check(fellBack2, "attempt 2 must quarantine v2 and fall back")
        let afterFallbackEntries = try EmulatorCPIO.readEntries(from: store.overrideDirectory.appendingPathComponent("initfs.cpio"))
        try check(afterFallbackEntries.contains { $0.path == "apps/v1" }, "expected rollback from v2 to previous v1")

        // Once verified healthy, subsequent failure must NOT revert override
        store.recordBootLaunch(layer: .override)
        store.recordBootHealthy()
        let stVerified = store.status(bundled: bundledSource)
        try check(stVerified.bootState.verified && !stVerified.bootState.pendingVerify, "bootState should mark verified")
        store.recordBootLaunch(layer: .override)
        let fellBackVerified = store.recordBootFailure(reason: "later runtime exit", maxAttempts: 2)
        try check(!fellBackVerified, "verified override must not auto-revert on later failure")

        // Stock update detection when bundled app updates beneath active override
        let bundledSourceV2 = try createSourceTree(
            at: tmp.appendingPathComponent("App2.app/Contents/Resources/Emulator", isDirectory: true),
            version: "stock-2.0",
            kernelBytes: Data("K2".utf8) + makeMockVBM1Trailer(appsBound: false),
            rollbackFloor: 8,
            qemuMarker: "bundled2"
        )
        let stUpdate = store.status(bundled: bundledSourceV2)
        try check(stUpdate.stockUpdateAvailable, "status should report stockUpdateAvailable when bundled stock hash changes")

        // Preserve user data files across resetOS, then wipe on factoryResetDisk
        let storage = try EmulatorStorage(supportDirectory: support).prepare()
        let provisionedURL = storage.directory.appendingPathComponent("provisioned.json")
        let diskMarker = Data("USER_DISK_STATE".utf8)
        try diskMarker.write(to: storage.diskURL)
        try Data("PROVISIONED".utf8).write(to: provisionedURL)

        try store.resetOS(bundled: bundledSourceV2)
        let stReset = store.status(bundled: bundledSourceV2)
        try check(stReset.layer == .stock && !stReset.overrideActive, "resetOS should return to stock")
        try check(try Data(contentsOf: storage.diskURL) == diskMarker, "resetOS must preserve emulator.disk")
        try check(FileManager.default.fileExists(atPath: provisionedURL.path), "resetOS must preserve provisioned.json")

        try EmulatorOSStore.factoryResetDisk(supportDirectory: support)
        try check(!FileManager.default.fileExists(atPath: storage.diskURL.path), "factoryResetDisk must delete emulator.disk")
        try check(!FileManager.default.fileExists(atPath: provisionedURL.path), "factoryResetDisk must delete provisioned.json")
    }

    // MARK: - 3. EmulatorProcessGuard & real emulator-supervisor SIGKILL survival

    private static func testProcessGuardAndSupervisorSIGKILL() throws {
        let tmp = try makeTempDir(tag: "procguard")
        var pidsToCleanup: [pid_t] = []
        defer {
            for p in pidsToCleanup where p > 0 {
                Darwin.kill(p, SIGKILL)
                var st: Int32 = 0
                _ = Darwin.waitpid(p, &st, 0)
            }
            try? FileManager.default.removeItem(at: tmp)
        }

        let support = tmp.appendingPathComponent("support", isDirectory: true)
        let guardA = EmulatorProcessGuard(supportDirectory: support)
        let guardB = EmulatorProcessGuard(supportDirectory: support)
        try check(try guardA.acquireInstanceLock(), "guardA must acquire instance.lock")
        try check(!(try guardB.acquireInstanceLock()), "guardB must fail while guardA holds instance.lock")
        guardA.releaseInstanceLock()
        try check(try guardB.acquireInstanceLock(), "guardB must acquire after guardA releases")
        guardB.releaseInstanceLock()

        // Orphan PID safety check: never kill unrelated live process (/bin/sleep)
        let sleeper = Process()
        sleeper.executableURL = URL(fileURLWithPath: "/bin/sleep")
        sleeper.arguments = ["60"]
        try sleeper.run()
        let sleepPid = sleeper.processIdentifier
        pidsToCleanup.append(sleepPid)

        let diskURL = support.appendingPathComponent("emulator/emulator.disk")
        let sleepStart = EmulatorProcessGuard.processStartTimeUsec(pid: sleepPid) ?? 0
        try check(sleepStart > 0, "expected startTimeUsec for sleep process")
        try check(!EmulatorProcessGuard.verifyTargetProcess(pid: sleepPid, expectedStartTimeUsec: sleepStart, requiredDiskPath: diskURL.path),
                  "unrelated /bin/sleep must fail verifyTargetProcess")

        let bogusRecord = EmulatorProcessGuard.PIDRecord(
            supervisorPid: 0,
            qemuPid: sleepPid,
            qemuPgid: sleepPid,
            qemuStartTimeUsec: sleepStart,
            diskPath: diskURL.path,
            qmpSocketPath: tmp.appendingPathComponent("missing.sock").path,
            sessionDir: tmp.path,
            sessionUUID: UUID().uuidString
        )
        try guardA.writePIDRecord(bogusRecord)
        let reapBogus = guardA.reapOrphanIfNeeded(expectedDiskURL: diskURL)
        try check(reapBogus == .staleCleaned, "reapOrphanIfNeeded must clean stale bogus record without killing /bin/sleep, got \(reapBogus)")
        try check(Darwin.kill(sleepPid, 0) == 0, "/bin/sleep must still be alive")
        sleeper.terminate()
        sleeper.waitUntilExit()

        // Build real emulator-supervisor into tmp
        let supBin = tmp.appendingPathComponent("emulator-supervisor")
        let buildSup = try runTool(
            executable: "/bin/bash",
            arguments: ["companion/mac/EmulatorSupervisor/build.sh", supBin.path],
            cwd: repoRoot()
        )
        try check(buildSup.status == 0, "EmulatorSupervisor/build.sh failed: \(buildSup.stderr)\n\(buildSup.stdout)")

        // Compile mock-qemu.c and mock-parent.c for end-to-end SIGKILL + fcntl lock survival verification
        let mockQemuSrc = tmp.appendingPathComponent("mock-qemu.c")
        let mockQemuBin = tmp.appendingPathComponent("mock-qemu")
        let mockParentSrc = tmp.appendingPathComponent("mock-parent.c")
        let mockParentBin = tmp.appendingPathComponent("mock-parent")

        let mockQemuCode = #"""
        #include <arpa/inet.h>
        #include <errno.h>
        #include <fcntl.h>
        #include <poll.h>
        #include <signal.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/socket.h>
        #include <sys/un.h>
        #include <unistd.h>

        static volatile sig_atomic_t g_quit = 0;
        static void on_term(int sig) { (void)sig; g_quit = 1; }

        int main(int argc, char **argv) {
            const char *disk_path = NULL;
            const char *qmp_path = NULL;
            const char *ready_path = NULL;
            int ignore_signals = 0;
            for (int i = 1; i < argc; i++) {
                if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc) disk_path = argv[++i];
                else if (strcmp(argv[i], "--qmp") == 0 && i + 1 < argc) qmp_path = argv[++i];
                else if (strcmp(argv[i], "--ready") == 0 && i + 1 < argc) ready_path = argv[++i];
                else if (strcmp(argv[i], "--ignore-signals") == 0) ignore_signals = 1;
            }
            if (!disk_path || !qmp_path || !ready_path) return 2;
            if (ignore_signals) {
                signal(SIGTERM, SIG_IGN);
            } else {
                signal(SIGTERM, on_term);
            }
            int dfd = open(disk_path, O_RDWR | O_CREAT, 0644);
            if (dfd < 0) return 3;
            struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0};
            if (fcntl(dfd, F_SETLK, &fl) != 0) return 4;

            unlink(qmp_path);
            int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (sfd < 0) return 5;
            struct sockaddr_un sa;
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", qmp_path);
            if (bind(sfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return 6;
            if (listen(sfd, 4) != 0) return 7;

            int rfd = open(ready_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (rfd >= 0) { char pidbuf[32]; int n = snprintf(pidbuf, sizeof(pidbuf), "%d\n", (int)getpid()); write(rfd, pidbuf, (size_t)n); close(rfd); }

            while (!g_quit) {
                struct pollfd pfd = {.fd = sfd, .events = POLLIN, .revents = 0};
                int pr = poll(&pfd, 1, 50);
                if (pr > 0 && (pfd.revents & POLLIN)) {
                    int cfd = accept(sfd, NULL, NULL);
                    if (cfd >= 0) {
                        const char *hello = "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":4}},\"capabilities\":[]}}\r\n";
                        write(cfd, hello, strlen(hello));
                        char buf[1024];
                        ssize_t nr;
                        while ((nr = read(cfd, buf, sizeof(buf) - 1)) > 0) {
                            buf[nr] = 0;
                            if (!ignore_signals) {
                                const char *ok = "{\"return\":{}}\r\n";
                                write(cfd, ok, strlen(ok));
                                if (strstr(buf, "\"quit\"")) { g_quit = 1; break; }
                            }
                        }
                        close(cfd);
                    }
                }
            }
            close(sfd);
            close(dfd);
            return 0;
        }
        """#

        let mockParentCode = #"""
        #include <fcntl.h>
        #include <spawn.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/wait.h>
        #include <unistd.h>

        extern char **environ;

        static void set_cloexec(int fd, int on) {
            int f = fcntl(fd, F_GETFD);
            if (f >= 0) fcntl(fd, F_SETFD, on ? (f | FD_CLOEXEC) : (f & ~FD_CLOEXEC));
        }

        int main(int argc, char **argv) {
            if (argc < 13) return 2;
            const char *sup_bin = argv[1];
            const char *qmp_sock = argv[2];
            const char *serial_log = argv[3];
            const char *qemu_log = argv[4];
            const char *touch_fifo = argv[5];
            const char *pid_file = argv[6];
            const char *disk_path = argv[7];
            const char *sess_dir = argv[8];
            const char *sess_uuid = argv[9];
            const char *ready_flag = argv[10];
            const char *mock_qemu = argv[11];
            int ignore_sig = atoi(argv[12]);

            int leash[2];
            if (pipe(leash) != 0) return 3;
            set_cloexec(leash[0], 0);
            set_cloexec(leash[1], 1);

            pid_t child = 0;
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_adddup2(&fa, leash[0], STDIN_FILENO);
            posix_spawn_file_actions_addclose(&fa, leash[0]);
            posix_spawn_file_actions_addclose(&fa, leash[1]);

            char ppid_str[32];
            snprintf(ppid_str, sizeof(ppid_str), "%d", (int)getpid());
            char *sup_argv[] = {
                (char *)sup_bin,
                "--parent-pid", ppid_str,
                "--qmp-socket", (char *)qmp_sock,
                "--serial-log", (char *)serial_log,
                "--qemu-log", (char *)qemu_log,
                "--touch-fifo", (char *)touch_fifo,
                "--pid-file", (char *)pid_file,
                "--disk-path", (char *)disk_path,
                "--session-dir", (char *)sess_dir,
                "--session-uuid", (char *)sess_uuid,
                "--",
                (char *)mock_qemu,
                "--disk", (char *)disk_path,
                "--qmp", (char *)qmp_sock,
                "--ready", (char *)ready_flag,
                ignore_sig ? "--ignore-signals" : "--normal",
                NULL
            };
            if (posix_spawn(&child, sup_bin, &fa, NULL, sup_argv, environ) != 0) return 4;
            posix_spawn_file_actions_destroy(&fa);
            close(leash[0]);

            // Wait indefinitely holding leash[1] open until killed with SIGKILL.
            for (;;) { sleep(60); }
            return 0;
        }
        """#

        try Data(mockQemuCode.utf8).write(to: mockQemuSrc)
        try Data(mockParentCode.utf8).write(to: mockParentSrc)
        let ccQemu = try runTool(executable: "/usr/bin/clang", arguments: ["-O2", mockQemuSrc.path, "-o", mockQemuBin.path])
        try check(ccQemu.status == 0, "clang mock-qemu failed: \(ccQemu.stderr)")
        let ccParent = try runTool(executable: "/usr/bin/clang", arguments: ["-O2", mockParentSrc.path, "-o", mockParentBin.path])
        try check(ccParent.status == 0, "clang mock-parent failed: \(ccParent.stderr)")

        for ignoreSignals in [false, true] {
            let caseDir = tmp.appendingPathComponent(ignoreSignals ? "sigkill-escalate" : "sigkill-qmp", isDirectory: true)
            let sessDir = caseDir.appendingPathComponent("session", isDirectory: true)
            try FileManager.default.createDirectory(at: sessDir, withIntermediateDirectories: true)
            let mockDisk = caseDir.appendingPathComponent("emulator.disk")
            try Data(count: 4096).write(to: mockDisk)
            let qmpSock = AgentIsolation.shortSocketURL(preferred: caseDir.appendingPathComponent("power.sock"), prefix: "qmp")
            let serialLog = caseDir.appendingPathComponent("serial.log")
            let qemuLog = caseDir.appendingPathComponent("qemu.log")
            let touchFifo = AgentIsolation.shortSocketURL(preferred: caseDir.appendingPathComponent("touch.fifo"), prefix: "tf")
            try check(Darwin.mkfifo(touchFifo.path, 0o600) == 0, "mkfifo touch.fifo failed")
            defer { _ = Darwin.unlink(touchFifo.path) }
            let pidFile = caseDir.appendingPathComponent("qemu.pid.json")
            let readyFlag = caseDir.appendingPathComponent("ready.txt")
            let sessUUID = UUID().uuidString

            let parentProc = Process()
            parentProc.executableURL = mockParentBin
            parentProc.arguments = [
                supBin.path, qmpSock.path, serialLog.path, qemuLog.path, touchFifo.path,
                pidFile.path, mockDisk.path, sessDir.path, sessUUID, readyFlag.path,
                mockQemuBin.path, ignoreSignals ? "1" : "0",
            ]
            try parentProc.run()
            let parentPid = parentProc.processIdentifier
            pidsToCleanup.append(parentPid)

            // Wait up to 3s for mock-qemu to hold POSIX fcntl lock and pidFile to exist
            let deadline = Date().addingTimeInterval(3.0)
            while Date() < deadline {
                if FileManager.default.fileExists(atPath: readyFlag.path),
                   FileManager.default.fileExists(atPath: pidFile.path) {
                    break
                }
                Thread.sleep(forTimeInterval: 0.02)
            }
            let qemuPidStr = (try? String(contentsOf: readyFlag, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let qemuPid = pid_t(qemuPidStr) ?? 0
            try check(qemuPid > 0, "mock-qemu failed to start (ignoreSignals=\(ignoreSignals))")
            pidsToCleanup.append(qemuPid)

            let recordData = try Data(contentsOf: pidFile)
            let record = try JSONDecoder().decode(EmulatorProcessGuard.PIDRecord.self, from: recordData)
            try check(record.qemuPid == qemuPid, "pid record qemuPid mismatch")
            try check(record.supervisorPid > 0, "pid record supervisorPid missing")
            pidsToCleanup.append(record.supervisorPid)

            // Confirm POSIX fcntl lock IS held right now
            let checkFD = Darwin.open(mockDisk.path, O_RDWR)
            try check(checkFD >= 0, "open mockDisk failed")
            defer { Darwin.close(checkFD) }
            var fl = flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
            try check(Darwin.fcntl(checkFD, F_GETLK, &fl) == 0, "F_GETLK failed")
            try check(fl.l_type == Int16(F_WRLCK) && fl.l_pid == qemuPid, "expected fcntl F_WRLCK held by qemuPid \(qemuPid), got type=\(fl.l_type) pid=\(fl.l_pid)")

            // SIGKILL parent!
            try check(Darwin.kill(parentPid, SIGKILL) == 0, "SIGKILL mock-parent failed")
            parentProc.waitUntilExit()

            // Verify emulator-supervisor terminates mock-qemu, releases fcntl lock, and removes itself cleanly
            let qDead = EmulatorProcessGuard.waitUntilDead(pid: qemuPid, timeout: ignoreSignals ? 5.0 : 3.0)
            try check(qDead, "mock-qemu \(qemuPid) survived parent SIGKILL (ignoreSignals=\(ignoreSignals))")
            let sDead = EmulatorProcessGuard.waitUntilDead(pid: record.supervisorPid, timeout: 3.0)
            try check(sDead, "emulator-supervisor \(record.supervisorPid) failed to exit after reaping mock-qemu")

            var flAfter = flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
            try check(Darwin.fcntl(checkFD, F_GETLK, &flAfter) == 0, "post-kill F_GETLK failed")
            try check(flAfter.l_type == Int16(F_UNLCK), "mockDisk fcntl lock remained held after SIGKILL cleanup")
            _ = Darwin.unlink(qmpSock.path)
        }
    }

    // MARK: - 4. EmulatorRAMInspector, AgentIsolation & VioletGlass --port 0

    private static func testRAMInspectorAgentIsolationAndVioletGlass() throws {
        let tmp = try makeTempDir(tag: "ramiso")
        defer { try? FileManager.default.removeItem(at: tmp) }

        // Sparse 1 GiB guest.ram
        let ramURL = tmp.appendingPathComponent("guest.ram")
        let rfd = Darwin.open(ramURL.path, O_RDWR | O_CREAT | O_TRUNC, 0o644)
        try check(rfd >= 0, "create sparse guest.ram failed")
        try check(Darwin.ftruncate(rfd, EmulatorRAMInspector.ramSize) == 0, "ftruncate 1 GiB sparse failed")

        let inspector = EmulatorRAMInspector()
        try check(inspector.attach(ramURL: ramURL), "EmulatorRAMInspector.attach failed")
        defer { inspector.detach() }

        // Helper to write LE UInt32 directly into guest.ram fd
        func writeRAMU32(offset: off_t, _ value: UInt32) throws {
            var le = value.littleEndian
            let n = withUnsafeBytes(of: &le) { Darwin.pwrite(rfd, $0.baseAddress!, 4, offset) }
            try check(n == 4, "pwrite RAM failed at \(offset)")
        }

        // Write non-black framebuffer pixels + DIRT header + CMPS telemetry
        var px: UInt32 = UInt32(0xFF_33_66_99).littleEndian
        try check(withUnsafeBytes(of: &px) { Darwin.pwrite(rfd, $0.baseAddress!, 4, EmulatorRAMInspector.framebufferOffset) } == 4, "write fb pixel failed")
        let dirtyOff = EmulatorRAMInspector.framebufferOffset + off_t(EmulatorRAMInspector.framebufferBytes)
        try writeRAMU32(offset: dirtyOff + 0, EmulatorRAMInspector.dirtyMagic)
        try writeRAMU32(offset: dirtyOff + 4, 0)
        try writeRAMU32(offset: dirtyOff + 8, 1600)
        try writeRAMU32(offset: dirtyOff + 12, 42) // seq
        try writeRAMU32(offset: dirtyOff + 16, 41) // seen

        let cmpsOff = dirtyOff + off_t(EmulatorRAMInspector.cmpsTrailerByteOffset)
        try writeRAMU32(offset: cmpsOff + 0, EmulatorRAMInspector.cmpsMagic)
        try writeRAMU32(offset: cmpsOff + 4, 62_500)
        try writeRAMU32(offset: cmpsOff + 8, 120)
        try writeRAMU32(offset: cmpsOff + 12, 2)
        try writeRAMU32(offset: cmpsOff + 16, 500)
        try writeRAMU32(offset: cmpsOff + 20, 900)
        try writeRAMU32(offset: cmpsOff + 24, 50_000)
        try writeRAMU32(offset: cmpsOff + 28, 1152)

        let cmps = inspector.readCompositorTelemetry()
        try check(cmps == EmulatorCompositorTelemetry(
            ticksPerMs: 62_500, frames: 120, overBudget: 2,
            lastTicks: 500, maxTicks: 900, totalTicks: 50_000, kilopixels: 1152
        ), "CMPS telemetry mismatch: \(String(describing: cmps))")
        if let cmps {
            try check(abs(cmps.lastFrameMs - (500.0 / 62_500.0)) < 1e-6, "lastFrameMs mismatch")
            try check(abs(cmps.maxFrameMs - (900.0 / 62_500.0)) < 1e-6, "maxFrameMs mismatch")
            try check(abs(cmps.avgFrameMs - ((50_000.0 / 120.0) / 62_500.0)) < 1e-6, "avgFrameMs mismatch")
        }
        let hvfCmps = EmulatorCompositorTelemetry(
            ticksPerMs: 24_000, frames: 10, overBudget: 0,
            lastTicks: 48_000, maxTicks: 72_000, totalTicks: 360_000, kilopixels: 1152
        )
        try check(abs(hvfCmps.lastFrameMs - 2.0) < 1e-6 && abs(hvfCmps.maxFrameMs - 3.0) < 1e-6 && abs(hvfCmps.avgFrameMs - 1.5) < 1e-6,
                  "24MHz HVF CMPS ms conversion mismatch")

        let frame1 = inspector.pollFramebufferIfChanged(lastSeq: 0, force: false, requireVisibleContent: true)
        try check(frame1 != nil && frame1?.seq == 42 && (frame1?.hasDirtyMagic ?? false) && (frame1?.seqChanged ?? false),
                  "first framebuffer poll should return seq 42 with seqChanged=true")
        let frame2 = inspector.pollFramebufferIfChanged(lastSeq: 42, force: false, requireVisibleContent: true)
        try check(frame2 == nil, "unchanged seq 42 with force=false should return nil")
        let frame3 = inspector.pollFramebufferIfChanged(lastSeq: 42, force: true, requireVisibleContent: true)
        try check(frame3 != nil && frame3?.seqChanged == false, "unchanged seq 42 with force=true should return seqChanged=false")
        let png = inspector.framebufferPNG()
        try check(png != nil && (png?.count ?? 0) > 100, "framebufferPNG should produce valid PNG data")

        // Power page check (0x4900_2000)
        try check(inspector.setBattery(percent: 42), "setBattery failed")
        try check(inspector.wake(), "wake failed")
        try check(inspector.pressPowerKey(holdMs: 30), "pressPowerKey failed")
        let pwr = inspector.readPowerState()
        try check(pwr?.batteryPercent == 42, "batteryPercent expected 42, got \(String(describing: pwr?.batteryPercent))")
        try check(pwr?.powerKeyPresses == 1, "powerKeyPresses expected 1, got \(String(describing: pwr?.powerKeyPresses))")

        // OLOG wraparound drain check (0x4922_0000)
        let ologOff = EmulatorRAMInspector.ologOffset
        let ringCap = Int(EmulatorRAMInspector.ologRingCapacity) // 4088
        try writeRAMU32(offset: ologOff + 0, EmulatorRAMInspector.ologMagic)
        let initialText = Array("boot-line-1\n".utf8)
        let writeInit = Darwin.pwrite(rfd, initialText, initialText.count, ologOff + 8)
        try check(writeInit == initialText.count, "write initial OLOG failed")
        try writeRAMU32(offset: ologOff + 4, UInt32(initialText.count))

        let logURL = tmp.appendingPathComponent("runtime.log")
        let drained1 = inspector.drainRuntimeLog(to: logURL)
        try check(drained1 == initialText.count, "expected \(initialText.count) OLOG bytes, got \(drained1)")

        // Wrap around ring buffer cleanly (advance head near ringCap, then past ringCap + 10)
        let preWrap = ringCap - 10
        let padBytes = [UInt8](repeating: 0x58, count: preWrap - initialText.count)
        _ = Darwin.pwrite(rfd, padBytes, padBytes.count, ologOff + 8 + off_t(initialText.count))
        let wrapTail = Array("TAIL_PART_".utf8) // 10 bytes reaching ringCap
        let wrapHead = Array("WRAPPED_OK\n".utf8) // 11 bytes at offset 0..<11
        _ = Darwin.pwrite(rfd, wrapTail, wrapTail.count, ologOff + 8 + off_t(preWrap))
        _ = Darwin.pwrite(rfd, wrapHead, wrapHead.count, ologOff + 8)
        try writeRAMU32(offset: ologOff + 4, UInt32(ringCap + wrapHead.count))
        let drained2 = inspector.drainRuntimeLog(to: logURL)
        try check(drained2 > 0, "wrapped OLOG drain returned 0")
        let fullLog = String(data: try Data(contentsOf: logURL), encoding: .utf8) ?? ""
        try check(fullLog.contains("boot-line-1\n") && fullLog.contains("TAIL_PART_WRAPPED_OK\n"), "OLOG wraparound lost bytes: \(fullLog)")
        Darwin.close(rfd)

        // AgentIsolation checks
        let isoDir = tmp.appendingPathComponent("iso-support/nested/very/long/directory/name/for/testing/unix/socket/path/length/limits/on/macos", isDirectory: true)
        let resolvedDir = AgentIsolation.resolveSupportDirectory(
            arguments: ["VioletAgent", "--support-dir", isoDir.path],
            environment: [:]
        )
        try check(resolvedDir?.standardizedFileURL == isoDir.standardizedFileURL, "--support-dir resolution mismatch")
        let shortSock = AgentIsolation.shortSocketURL(preferred: isoDir.appendingPathComponent("control.sock"), prefix: "ctl")
        try check(shortSock.path.utf8.count < 104, "shortSocketURL exceeded 104B sun_path limit: \(shortSock.path.utf8.count)")
        let defs = AgentIsolation.isolatedDefaults(supportDirectory: isoDir, profile: "Prod")
        defs.set("hello", forKey: "red_team_iso_key")
        try check(UserDefaults.standard.string(forKey: "red_team_iso_key") == nil, "isolatedDefaults leaked into standard defaults")
        defs.removeObject(forKey: "red_team_iso_key")

        // VioletGlass --port 0 live ephemeral bind check
        let vgBin = tmp.appendingPathComponent("violet-glass")
        let buildVG = try runTool(
            executable: "/bin/bash",
            arguments: ["companion/mac/VioletGlass/build.sh", vgBin.path],
            cwd: repoRoot()
        )
        try check(buildVG.status == 0, "VioletGlass/build.sh failed: \(buildVG.stderr)\n\(buildVG.stdout)")

        let vg = Process()
        vg.executableURL = vgBin
        vg.arguments = ["--port", "0", "--watch-stdin"]
        var vgEnv = ProcessInfo.processInfo.environment
        vgEnv["VIOLET_GLASS_TOKEN"] = "test-red-team-token"
        vg.environment = vgEnv
        let vgStdin = Pipe()
        let vgStdout = Pipe()
        let vgStderr = Pipe()
        vg.standardInput = vgStdin
        vg.standardOutput = vgStdout
        vg.standardError = vgStderr
        try vg.run()
        defer {
            try? vgStdin.fileHandleForWriting.close()
            if vg.isRunning { vg.terminate() }
            vg.waitUntilExit()
        }

        // Read until VIOLET_GLASS_PORT= appears (non-blocking poll via async buffer / readableData)
        var outStr = ""
        let vgDeadline = Date().addingTimeInterval(5.0)
        let outFD = vgStdout.fileHandleForReading.fileDescriptor
        let curFlags = Darwin.fcntl(outFD, F_GETFL)
        _ = Darwin.fcntl(outFD, F_SETFL, curFlags | O_NONBLOCK)
        var boundPort: Int = 0
        while Date() < vgDeadline {
            var buf = [UInt8](repeating: 0, count: 1024)
            let nr = Darwin.read(outFD, &buf, buf.count)
            if nr > 0 {
                outStr += String(bytes: buf[0..<nr], encoding: .utf8) ?? ""
                for line in outStr.split(separator: "\n") where line.hasPrefix("VIOLET_GLASS_PORT=") {
                    boundPort = Int(line.dropFirst("VIOLET_GLASS_PORT=".count)) ?? 0
                }
                if boundPort > 0 { break }
            }
            if !vg.isRunning { break }
            Thread.sleep(forTimeInterval: 0.02)
        }
        try check(boundPort > 0 && boundPort <= 65535, "VioletGlass --port 0 failed to emit valid VIOLET_GLASS_PORT; out='\(outStr)'")
        try vgStdin.fileHandleForWriting.close()
        let exited = EmulatorProcessGuard.waitUntilDead(pid: vg.processIdentifier, timeout: 3.0)
        try check(exited, "VioletGlass failed to exit on stdin EOF")
    }

    // MARK: - 5. EmulatorShmRing (VSHM Multi-Touch, Doorbells, Command/Event, 32 KiB Logs, 256 KiB Bulk & Reset)

    private static func testEmulatorShmRing() throws {
        // Verify Apple Silicon 16 KiB page alignment invariant
        try check(EmulatorShmRing.shmOffset % 16384 == 0, "shmOffset must be 16 KiB aligned")
        try check(EmulatorShmRing.shmBytes % 16384 == 0, "shmBytes must be 16 KiB aligned")

        let tmp = try makeTempDir(tag: "shmring")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let ramURL = tmp.appendingPathComponent("guest.ram")
        let rfd = Darwin.open(ramURL.path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        try check(rfd >= 0, "open sparse ramURL failed")
        defer { Darwin.close(rfd) }
        try check(Darwin.ftruncate(rfd, EmulatorRAMInspector.ramSize) == 0, "ftruncate failed")

        let sess = EmulatorShmRing.prepareGuestRAMBeforeLaunch(ramURL: ramURL)
        try check(sess != 0, "prepareGuestRAMBeforeLaunch returned 0 session")

        // Map guest perspective on same RAM region + DBL1 page
        var dblRead: UInt32 = 0
        try check(withUnsafeMutableBytes(of: &dblRead) {
            Darwin.pread(rfd, $0.baseAddress!, 4, EmulatorShmRing.dblFixtureOffset)
        } == 4, "pread DBL1 failed")
        try check(UInt32(littleEndian: dblRead) == EmulatorShmRing.dblMagic, "DBL1 magic mismatch")

        let ringPtr = Darwin.mmap(nil, EmulatorShmRing.shmBytes, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, EmulatorShmRing.shmOffset)!
        try check(ringPtr != MAP_FAILED, "guest mmap failed")
        defer { Darwin.munmap(ringPtr, EmulatorShmRing.shmBytes) }

        var fds: [Int32] = [0, 0]
        try check(Darwin.pipe(&fds) == 0, "pipe failed")
        defer { Darwin.close(fds[0]); Darwin.close(fds[1]) }

        let shm = EmulatorShmRing()
        try check(shm.attach(ramURL: ramURL), "shm.attach failed")
        defer { shm.detach() }
        shm.setDoorbellFD(fds[1])

        // Simulate guest Display + OPEN_RT initialization
        func gStore32(_ off: Int, _ val: UInt32) {
            ringPtr.storeBytes(of: val.littleEndian, toByteOffset: off, as: UInt32.self)
        }
        func gStore64(_ off: Int, _ val: UInt64) {
            ringPtr.storeBytes(of: val.littleEndian, toByteOffset: off, as: UInt64.self)
        }
        func gLoad16(_ off: Int) -> UInt16 {
            UInt16(littleEndian: ringPtr.loadUnaligned(fromByteOffset: off, as: UInt16.self))
        }
        func gLoad32(_ off: Int) -> UInt32 {
            UInt32(littleEndian: ringPtr.loadUnaligned(fromByteOffset: off, as: UInt32.self))
        }
        func gLoad64(_ off: Int) -> UInt64 {
            UInt64(littleEndian: ringPtr.loadUnaligned(fromByteOffset: off, as: UInt64.self))
        }

        // Display ACK ready
        gStore32(EmulatorShmRing.offG2HDisplayAck + 0x04, EmulatorShmRing.vshmVersion)
        gStore32(EmulatorShmRing.offG2HDisplayAck + 0x08, sess)
        OSMemoryBarrier()
        gStore32(EmulatorShmRing.offG2HDisplayAck + 0x00, EmulatorShmRing.vshmMagic)

        // OPEN_RT G2H header ready
        gStore32(EmulatorShmRing.offG2HHdr + 0x04, EmulatorShmRing.vshmVersion)
        gStore32(EmulatorShmRing.offG2HHdr + 0x08, sess)
        gStore32(EmulatorShmRing.offG2HHdr + 0x0c, 2) // STATE_READY
        gStore32(EmulatorShmRing.offG2HHdr + 0x14, 1) // epoch
        OSMemoryBarrier()
        gStore32(EmulatorShmRing.offG2HHdr + 0x00, EmulatorShmRing.vshmMagic)

        try check(shm.isDisplayReady, "expected isDisplayReady")
        try check(shm.isGuestReady, "expected isGuestReady")
        let flags = gLoad32(EmulatorShmRing.offH2GCmdHdr + EmulatorShmRing.h2gFlagsOffset)
        try check(flags & EmulatorShmRing.h2gFlagLargeAck != 0, "host must opt in to acknowledged replies")

        // 1. Multi-touch SPSC ring wraparound (>64 frames) + Display doorbell 0x5A + ACK wait
        for idx in 1...80 {
            let contacts = [
                ShmTouchContact(x: 200 + idx, y: 400, slotId: 0, state: idx == 80 ? 3 : (idx == 1 ? 1 : 2)),
                ShmTouchContact(x: 500 - idx, y: 900, slotId: 1, state: idx == 80 ? 3 : (idx == 1 ? 1 : 2)),
            ]
            let (ok, seq) = shm.sendTouchFrame(contacts: contacts, resetAll: idx == 80)
            try check(ok && seq == UInt32(idx), "sendTouchFrame \(idx) mismatch")
            let slot = (idx - 1) & (EmulatorShmRing.touchRingCap - 1)
            let fOff = EmulatorShmRing.offH2GTouchRing + slot * EmulatorShmRing.touchFrameBytes
            try check(gLoad32(fOff) == seq, "touch slot seq mismatch")
            try check(gLoad16(fOff + 4) == 2, "touch contact count mismatch")
        }
        // Drain pipe doorbells & confirm 0x5A
        var bellBuf = [UInt8](repeating: 0, count: 256)
        let nBell = Darwin.read(fds[0], &bellBuf, bellBuf.count)
        try check(nBell >= 2 && bellBuf[0] == 0x5a, "expected 0x5a touch doorbell byte")

        // Simulate Display acking frame 80
        gStore32(EmulatorShmRing.offG2HDisplayAck + 0x0c, 80)
        gStore32(EmulatorShmRing.offG2HDisplayAck + 0x10, 80)
        gStore64(EmulatorShmRing.offG2HDisplayAck + 0x20, 123_456_789)
        let ack = shm.waitForDisplayTouchAck(seq: 80, timeoutMs: 200)
        try check(ack.acked && ack.displayGuestNs == 123_456_789, "Display touch ACK failed")

        // 2. Simulated guest command responder handling Ping, Large Response (>220 B), and 320 KiB Bulk Install (>256 KiB ring wrap!)
        let stopGuest = DispatchSemaphore(value: 0)
        let guestDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInteractive).async {
            defer { guestDone.signal() }
            var cmdTail: UInt32 = 0
            var evHead: UInt32 = 0
            var bulkTail: UInt64 = 0
            var largeSeq: UInt32 = 0
            var collectedBulk = Data()

            while stopGuest.wait(timeout: .now()) == .timedOut {
                OSMemoryBarrier()
                let cmdHead = gLoad32(EmulatorShmRing.offH2GCmdHdr + 0x10)
                if cmdHead == cmdTail {
                    usleep(50)
                    continue
                }
                while cmdTail != cmdHead {
                    let ack = gLoad32(EmulatorShmRing.offH2GCmdHdr + EmulatorShmRing.h2gLargeAckOffset)
                    if largeSeq != ack {
                        usleep(50)
                        break
                    }
                    // The ping is followed by two concurrent list requests.
                    // Keep both in the command ring before publishing either.
                    if cmdTail == 1 && cmdHead == 2 {
                        usleep(50)
                        break
                    }
                    let cSlot = Int(cmdTail & UInt32(EmulatorShmRing.cmdRingCap - 1))
                    let cBase = EmulatorShmRing.offH2GCmdRing + cSlot * EmulatorShmRing.cmdBytes
                    let reqId = gLoad32(cBase + 0x00)
                    let op = gLoad16(cBase + 0x04)
                    let arg0 = gLoad32(cBase + 0x08)
                    let arg1 = gLoad32(cBase + 0x0c)
                    let arg2 = gLoad64(cBase + 0x10)
                    cmdTail = cmdTail &+ 1
                    gStore32(EmulatorShmRing.offG2HHdr + 0x18, cmdTail)

                    var evFlags: UInt16 = 0
                    var evArg0: UInt32 = 0
                    var evArg1: UInt32 = 0
                    var body = Data("{\"ok\":true}".utf8)

                    if op == EmulatorShmRing.cmdListApps {
                        largeSeq &+= 1
                        let bigJson = "{\"ok\":true,\"generation\":\(largeSeq),\"apps\":[" +
                            (0..<25).map { "\"app\($0)\"" }.joined(separator: ",") + "]}"
                        body = Data(bigJson.utf8)
                        memcpy(ringPtr + EmulatorShmRing.offG2HLargeResp, [UInt8](body), body.count)
                        gStore32(EmulatorShmRing.offG2HHdr + 0x34, largeSeq)
                        evFlags = EmulatorShmRing.evFlagLargeResp
                        evArg0 = UInt32(body.count)
                        evArg1 = largeSeq
                    } else if op == EmulatorShmRing.cmdInstallChunk {
                        let len = Int(arg1)
                        let mask = EmulatorShmRing.bulkRingBytes - 1
                        let start = Int(arg2 & UInt64(mask))
                        let first = min(EmulatorShmRing.bulkRingBytes - start, len)
                        collectedBulk.append(Data(bytes: ringPtr + EmulatorShmRing.offH2GBulkRing + start, count: first))
                        if first < len {
                            collectedBulk.append(Data(bytes: ringPtr + EmulatorShmRing.offH2GBulkRing, count: len - first))
                        }
                        bulkTail = arg2 &+ UInt64(len)
                        OSMemoryBarrier()
                        gStore64(EmulatorShmRing.offG2HHdr + 0x20, bulkTail)
                        evArg0 = arg0 + arg1
                    } else if op == EmulatorShmRing.cmdInstallCommit {
                        evArg0 = UInt32(collectedBulk.count)
                    }

                    let eSlot = Int(evHead & UInt32(EmulatorShmRing.eventRingCap - 1))
                    let eBase = EmulatorShmRing.offG2HEventRing + eSlot * EmulatorShmRing.eventBytes
                    memset(ringPtr + eBase, 0, EmulatorShmRing.eventBytes)
                    ringPtr.storeBytes(of: (evHead &+ 1).littleEndian, toByteOffset: eBase + 0x00, as: UInt32.self)
                    ringPtr.storeBytes(of: EmulatorShmRing.evCmdDone.littleEndian, toByteOffset: eBase + 0x04, as: UInt16.self)
                    ringPtr.storeBytes(of: evFlags.littleEndian, toByteOffset: eBase + 0x06, as: UInt16.self)
                    ringPtr.storeBytes(of: reqId.littleEndian, toByteOffset: eBase + 0x08, as: UInt32.self)
                    ringPtr.storeBytes(of: Int32(0).littleEndian, toByteOffset: eBase + 0x0c, as: Int32.self)
                    ringPtr.storeBytes(of: evArg0.littleEndian, toByteOffset: eBase + 0x10, as: UInt32.self)
                    ringPtr.storeBytes(of: evArg1.littleEndian, toByteOffset: eBase + 0x14, as: UInt32.self)
                    if evFlags == 0 {
                        ringPtr.storeBytes(of: UInt16(body.count).littleEndian, toByteOffset: eBase + 0x20, as: UInt16.self)
                        _ = body.withUnsafeBytes { raw in
                            memcpy(ringPtr + eBase + 0x24, raw.baseAddress!, body.count)
                        }
                    }
                    OSMemoryBarrier()
                    evHead = evHead &+ 1
                    gStore32(EmulatorShmRing.offG2HHdr + 0x1c, evHead)
                }
            }
        }
        var guestRunning = true
        defer {
            if guestRunning {
                stopGuest.signal()
                guestDone.wait()
            }
        }

        let pingRes = shm.ping()
        try check(pingRes.ok, "shm.ping failed: \(pingRes.text)")

        let listLock = NSLock()
        var lists: [ShmCmdResult] = []
        DispatchQueue.concurrentPerform(iterations: 2) { _ in
            let result = shm.listApps()
            listLock.lock()
            lists.append(result)
            listLock.unlock()
        }
        try check(lists.allSatisfy { $0.ok && ($0.json?["apps"] as? [String])?.count == 25 },
                  "both queued requests must copy a complete large reply")
        try check(Set(lists.compactMap { $0.json?["generation"] as? Int }) == [1, 2],
                  "both large replies must survive with distinct contents")
        try check(gLoad32(EmulatorShmRing.offH2GCmdHdr + EmulatorShmRing.h2gLargeAckOffset) == 2,
                  "copying the second reply must release the response window")

        // Bulk stream 320 KiB (exceeds 256 KiB H2G_BULK_RING capacity to force ring wraparound!)
        let bigPayload = Data((0..<(320 * 1024)).map { UInt8($0 & 0xff) })
        let instRes = shm.installArtifact(name: "benchapp", title: "Bench", data: bigPayload, rawELF: false)
        try check(instRes.ok && instRes.arg0 == UInt32(bigPayload.count), "320 KiB wrapped bulk install failed")

        // 3. 32 KiB log ring wraparound drain
        let logURL = tmp.appendingPathComponent("runtime.log")
        let logLine = Data(repeating: 0x41, count: 20_000) + Data("\nsecond\n".utf8)
        // Write wrapped across 32 KiB boundary
        let logStart = 28_000
        let firstPart = EmulatorShmRing.logRingBytes - logStart
        _ = logLine.withUnsafeBytes { raw in
            memcpy(ringPtr + EmulatorShmRing.offG2HLogRing + logStart, raw.baseAddress!, firstPart)
            memcpy(ringPtr + EmulatorShmRing.offG2HLogRing, raw.baseAddress!.advanced(by: firstPart), logLine.count - firstPart)
        }
        gStore64(EmulatorShmRing.offG2HHdr + 0x28, UInt64(logStart + logLine.count))
        let drainedFirst = shm.drainLogs(to: logURL)
        try check(drainedFirst == logStart + logLine.count || drainedFirst == EmulatorShmRing.logRingBytes, "expected log drain, got \(drainedFirst)")
        // Second incremental log write cleanly wraps around 32 KiB
        let extraMsg = Data("[open] VSHM log OK\n".utf8)
        let headBefore = gLoad64(EmulatorShmRing.offG2HHdr + 0x28)
        let sOff = Int(headBefore & UInt64(EmulatorShmRing.logRingBytes - 1))
        _ = extraMsg.withUnsafeBytes { memcpy(ringPtr + EmulatorShmRing.offG2HLogRing + sOff, $0.baseAddress!, extraMsg.count) }
        OSMemoryBarrier()
        gStore64(EmulatorShmRing.offG2HHdr + 0x28, headBefore &+ UInt64(extraMsg.count))
        try check(shm.drainLogs(to: logURL) == extraMsg.count, "incremental wrapped log drain mismatch")
        let logDisk = try String(contentsOf: logURL, encoding: .utf8)
        try check(logDisk.contains("[open] VSHM log OK"), "missing incremental log line")

        // 4. Seqlock telemetry & session rotation on reset
        gStore32(EmulatorShmRing.offG2HHdr + 0x80, 2)
        gStore32(EmulatorShmRing.offG2HHdr + 0x84, EmulatorShmRing.tfLocked | EmulatorShmRing.tfPinSet)
        let fgBytes = Data("calculator\0".utf8)
        _ = fgBytes.withUnsafeBytes { memcpy(ringPtr + EmulatorShmRing.offG2HHdr + 0xa0, $0.baseAddress!, fgBytes.count) }
        OSMemoryBarrier()
        let telem = shm.readTelemetry()
        try check(telem?.locked == true && telem?.pinSet == true && telem?.fgApp == "calculator", "seqlock telemetry mismatch")

        // This mock owns counters for a single boot. Join it before clearing RAM:
        // unlike Open Runtime it has no session-change handler, so its old cmdTail
        // would otherwise consume stale commands after cmdHead resets to zero.
        stopGuest.signal()
        guestDone.wait()
        guestRunning = false
        shm.rotateSessionBeforeReset(ramURL: ramURL)
        try check(!shm.isGuestReady && !shm.isDisplayReady, "reset must invalidate previous guest acks until reboot")
        let beforeReconnect = gLoad32(EmulatorShmRing.offH2GCmdHdr + 0x08)
        shm.detach()
        try check(gLoad32(EmulatorShmRing.offH2GCmdHdr) == 0, "detach must revoke the host session")
        // Also cover reconnecting to a guest left by a crashed host.
        gStore32(EmulatorShmRing.offH2GCmdHdr + 0x04, EmulatorShmRing.vshmVersion)
        gStore32(EmulatorShmRing.offH2GCmdHdr + 0x08, beforeReconnect)
        gStore32(EmulatorShmRing.offH2GCmdHdr, EmulatorShmRing.vshmMagic)
        try check(shm.attach(ramURL: ramURL), "reconnect failed")
        try check(gLoad32(EmulatorShmRing.offH2GCmdHdr + 0x08) != beforeReconnect,
                  "reconnect must use a new owner session")
        try check(!shm.isGuestReady, "the old guest acknowledgement must not authorize the new session")
    }

    // MARK: - 6. Live RAM Hot-Swap (VHSP) Protocol & initfs Override Persistence

    private static func testHotSwapProtocolAndPersistence() throws {
        let tmp = try makeTempDir(tag: "vhsp")
        defer { try? FileManager.default.removeItem(at: tmp) }

        // 5a. Sparse 1 GiB guest.ram with VHSP + DIRT trailers
        let ramURL = tmp.appendingPathComponent("guest.ram")
        let rfd = Darwin.open(ramURL.path, O_RDWR | O_CREAT | O_TRUNC, 0o644)
        try check(rfd >= 0, "create sparse guest.ram failed")
        defer { Darwin.close(rfd) }
        try check(Darwin.ftruncate(rfd, EmulatorRAMInspector.ramSize) == 0, "ftruncate 1 GiB sparse failed")

        let vhspOff = EmulatorRAMInspector.hotswapOffset
        let dirtyOff = EmulatorRAMInspector.framebufferOffset + off_t(EmulatorRAMInspector.framebufferBytes)

        @Sendable func pwriteU32(_ off: off_t, _ val: UInt32) {
            var le = val.littleEndian
            _ = withUnsafeBytes(of: &le) { Darwin.pwrite(rfd, $0.baseAddress!, 4, off) }
        }
        @Sendable func pwriteU64(_ off: off_t, _ val: UInt64) {
            var le = val.littleEndian
            _ = withUnsafeBytes(of: &le) { Darwin.pwrite(rfd, $0.baseAddress!, 8, off) }
        }
        @Sendable func preadU32(_ off: off_t) -> UInt32 {
            var le: UInt32 = 0
            _ = withUnsafeMutableBytes(of: &le) { Darwin.pread(rfd, $0.baseAddress!, 4, off) }
            return UInt32(littleEndian: le)
        }
        @Sendable func pwriteBytes(_ off: off_t, _ bytes: [UInt8]) {
            _ = bytes.withUnsafeBytes { Darwin.pwrite(rfd, $0.baseAddress!, bytes.count, off) }
        }
        @Sendable func preadData(_ off: off_t, count: Int) -> Data {
            var buf = [UInt8](repeating: 0, count: count)
            let nr = buf.withUnsafeMutableBytes { Darwin.pread(rfd, $0.baseAddress!, count, off) }
            return nr > 0 ? Data(buf[0..<nr]) : Data()
        }

        let inspector = EmulatorRAMInspector()
        try check(inspector.attach(ramURL: ramURL), "EmulatorRAMInspector.attach failed")
        defer { inspector.detach() }

        try check(!inspector.isVHSPAvailable(), "VHSP must report unavailable before guest sets magic+ready")

        // Seed VHSP + DIRT header
        pwriteU32(vhspOff + 0x00, EmulatorRAMInspector.vhspMagic)
        pwriteU32(vhspOff + 0x04, EmulatorRAMInspector.vhspVersion)
        pwriteU32(vhspOff + 0x08, EmulatorRAMInspector.vhspFlagReady | EmulatorRAMInspector.vhspFlagShadowLaunch)
        pwriteU32(vhspOff + 0x0C, UInt32(EmulatorRAMInspector.hotswapMaxPayloadBytes))
        pwriteU32(vhspOff + 0x10, 0) // req_seq
        pwriteU32(vhspOff + 0x14, 0) // ack_seq

        pwriteU32(dirtyOff + 0, EmulatorRAMInspector.dirtyMagic)
        pwriteU32(dirtyOff + 12, 10) // initial DIRT.seq
        try check(inspector.isVHSPAvailable(), "VHSP must report available once guest magic+ready are set")

        // 5b. Preflight validation rejects bad binaries, bad names, and oversize payloads
        let nonELF = Data("not-an-elf".utf8)
        let execELF = makeTestELF(eType: 2) // ET_EXEC
        let wxELF = makeTestELF(eType: 3, seg0Flags: 7) // PF_R|PF_W|PF_X
        let validELFV1 = makeTestELF(eType: 3)
        var validELFV2 = makeTestELF(eType: 3)
        validELFV2[validELFV2.count - 1] = 0x5A

        try checkThrows("VHSP must reject non-ELF payload") {
            _ = try inspector.hotSwap(name: "home", elfData: nonELF)
        }
        try checkThrows("VHSP must reject ET_EXEC") {
            _ = try inspector.hotSwap(name: "home", elfData: execELF)
        }
        try checkThrows("VHSP must reject W^X PT_LOAD") {
            _ = try inspector.hotSwap(name: "home", elfData: wxELF)
        }
        try checkThrows("VHSP must reject path traversal app name") {
            _ = try inspector.hotSwap(name: "../home", elfData: validELFV1)
        }
        try checkThrows("VHSP must reject oversize payload") {
            let huge = Data(count: EmulatorRAMInspector.hotswapMaxPayloadBytes + 1)
            _ = try inspector.hotSwap(name: "home", elfData: huge)
        }

        // 5c. Background mock guest responder thread handling 3 sequential VHSP requests
        final class ResponderBox: @unchecked Sendable {
            var stop = false
            var seenReq1HashOK = false
            var seenReq2Op: UInt32 = 0
            var seenReq3Op: UInt32 = 0
            var errorNote: String?
        }
        let box = ResponderBox()
        let v1Hash = Data(SHA256.hash(data: validELFV1))
        let guestSem = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            defer { guestSem.signal() }
            var lastAck: UInt32 = 0
            let deadline = Date().addingTimeInterval(8.0)
            while !box.stop && Date() < deadline {
                let req = preadU32(vhspOff + 0x10)
                if req != lastAck {
                    let op = preadU32(vhspOff + 0x18)
                    let payloadLen = Int(preadU32(vhspOff + 0x38))
                    let shaInHdr = preadData(vhspOff + 0x40, count: 32)
                    let nameData = preadData(vhspOff + 0x60, count: 64)
                    let nameEnd = nameData.firstIndex(of: 0) ?? nameData.count
                    let reqApp = String(decoding: nameData[0..<nameEnd], as: UTF8.self)

                    if req == 1 {
                        if op != EmulatorRAMInspector.vhspOpSwapApp || reqApp != "home" || payloadLen != validELFV1.count {
                            box.errorNote = "req1 unexpected op=\(op) app=\(reqApp) len=\(payloadLen)"
                        } else {
                            let pay = preadData(vhspOff + off_t(EmulatorRAMInspector.hotswapHeaderBytes), count: payloadLen)
                            box.seenReq1HashOK = (pay == validELFV1 && shaInHdr == v1Hash)
                        }
                        pwriteU32(vhspOff + 0x1C, EmulatorRAMInspector.vhspStatusOK)
                        pwriteU32(vhspOff + 0x24, 77) // newPID
                        pwriteU64(vhspOff + 0x28, 950_000) // guest_swap_ns
                        pwriteU64(vhspOff + 0x30, 3_400_000) // guest_first_frame_ns
                        pwriteBytes(vhspOff + 0xE0, Array("swapped ok\0".utf8))
                        pwriteU32(dirtyOff + 12, 11) // advance DIRT.seq
                        pwriteU32(vhspOff + 0x14, req)
                    } else if req == 2 {
                        box.seenReq2Op = op
                        pwriteU32(vhspOff + 0x1C, EmulatorRAMInspector.vhspStatusRolledBack)
                        pwriteU32(vhspOff + 0x20, 1) // rollback_seq
                        pwriteU32(vhspOff + 0x24, 78)
                        pwriteBytes(vhspOff + 0xA0, Array("home\0".utf8))
                        pwriteBytes(vhspOff + 0xE0, Array("fault in home_main\0".utf8))
                        pwriteU32(vhspOff + 0x14, req)
                    } else if req == 3 {
                        box.seenReq3Op = op
                        pwriteU32(vhspOff + 0x1C, EmulatorRAMInspector.vhspStatusOK)
                        pwriteU32(vhspOff + 0x20, 2) // rollback_seq
                        pwriteU32(vhspOff + 0x24, 9)
                        pwriteBytes(vhspOff + 0xE0, Array("restored stock\0".utf8))
                        pwriteU32(dirtyOff + 12, 12)
                        pwriteU32(vhspOff + 0x14, req)
                    }
                    lastAck = req
                    if req >= 3 { break }
                }
                usleep(200)
            }
        }

        let swap1 = try inspector.hotSwap(name: "home", elfData: validELFV1, launch: true)
        try check(swap1.ok && !swap1.rolledBack, "swap1 must succeed")
        try check(swap1.newPID == 77 && swap1.frameAdvanced, "swap1 PID/frame mismatch: \(swap1)")
        try check(swap1.guestSwapMs > 0 && swap1.guestFirstFrameMs > 0, "swap1 timings must be populated")
        try check(box.seenReq1HashOK && box.errorNote == nil, "guest payload/sha check failed: \(box.errorNote ?? "")")

        let swap2 = try inspector.hotSwap(name: "home", elfData: validELFV2, launch: true)
        try check(!swap2.ok && swap2.rolledBack && swap2.rollbackSeq == 1, "swap2 crash rollback mismatch: \(swap2)")
        try check(swap2.detail.contains("fault in home_main"), "swap2 detail mismatch: \(swap2.detail)")

        let rb = try inspector.rollbackHotSwap(appName: "home", toStock: true)
        try check(rb.ok && rb.rolledBack && rb.rollbackSeq == 2 && rb.newPID == 9, "explicit stock rollback mismatch: \(rb)")
        box.stop = true
        _ = guestSem.wait(timeout: .now() + 2.0)
        try check(box.seenReq3Op == EmulatorRAMInspector.vhspOpUnshadowToStock, "rollback toStock op mismatch")

        inspector.clearVHSPForReset()
        try check(!inspector.isVHSPAvailable(), "clearVHSPForReset must invalidate VHSP readiness")

        // 5d. EmulatorOSStore persistence, LKG/stock revert, previous/ preservation & VBM1 appsBound check
        let storeSupport = tmp.appendingPathComponent("store-support", isDirectory: true)
        let bundledRoot = tmp.appendingPathComponent("Bundled.app/Contents/Resources/Emulator", isDirectory: true)
        let stockHomeELF = makeTestELF(eType: 3)
        let bundledInitfs = tmp.appendingPathComponent("stock-initfs.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: stockHomeELF, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/.home", mode: 0o100644, data: Data("home\tHome\n".utf8), mtime: 0, isDirectory: false),
        ], to: bundledInitfs)
        let bundledSrc = try createSourceTree(
            at: bundledRoot,
            version: "stock-vhsp-1.0",
            kernelBytes: Data("K1".utf8) + makeMockVBM1Trailer(appsBound: false),
            initfsURL: bundledInitfs
        )
        let store = EmulatorOSStore(supportDirectory: storeSupport)

        // Stock -> persist hot-swapped home -> revertHotSwappedApp(toStock: true) collapses back to .stock
        var customELF1 = makeTestELF(eType: 3)
        customELF1[customELF1.count - 2] = 0x11
        var customELF2 = makeTestELF(eType: 3)
        customELF2[customELF2.count - 2] = 0x22

        let stSwapStock = try store.persistHotSwappedApp(name: "home", elfData: customELF1, title: "Home+", bundled: bundledSrc)
        try check(stSwapStock.layer == .override && stSwapStock.bootState.pendingVerify, "persistHotSwappedApp should create override with pendingVerify")
        let persistedHome = try EmulatorCPIO.readEntry(path: "apps/home", from: store.overrideDirectory.appendingPathComponent("initfs.cpio"))
        try check(persistedHome?.data == customELF1, "override/initfs.cpio must contain customELF1")

        let stCollapsed = try store.revertHotSwappedApp(name: "home", toStock: true, bundled: bundledSrc)
        try check(stCollapsed.layer == .stock && !stCollapsed.overrideActive, "reverting single stock hot-swap should return layer to .stock")

        // Preserve override/previous/ while updating and reverting a hot-swap on top of an existing custom override
        var v1Home = makeTestELF(eType: 3)
        v1Home[v1Home.count - 3] = 0xA1
        var v2Home = makeTestELF(eType: 3)
        v2Home[v2Home.count - 3] = 0xA2

        let ovV1 = tmp.appendingPathComponent("ov-v1.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: v1Home, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/.home", mode: 0o100644, data: Data("home\tV1\n".utf8), mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/marker", mode: 0o100644, data: Data("prev-marker".utf8), mtime: 0, isDirectory: false),
        ], to: ovV1)
        let ovV2 = tmp.appendingPathComponent("ov-v2.cpio")
        try EmulatorCPIO.write(entries: [
            CPIOEntry(path: "apps/home", mode: 0o100755, data: v2Home, mtime: 0, isDirectory: false),
            CPIOEntry(path: "apps/.home", mode: 0o100644, data: Data("home\tV2\n".utf8), mtime: 0, isDirectory: false),
        ], to: ovV2)
        _ = try store.applyOverride(initfsSource: ovV1, description: "v1", bundled: bundledSrc)
        _ = try store.applyOverride(initfsSource: ovV2, description: "v2", bundled: bundledSrc)

        _ = try store.persistHotSwappedApp(name: "home", elfData: customELF1, title: "HS1", bundled: bundledSrc)
        _ = try store.persistHotSwappedApp(name: "home", elfData: customELF2, title: "HS2", bundled: bundledSrc)
        let prevMarker = try EmulatorCPIO.readEntry(path: "apps/marker", from: store.previousDirectory.appendingPathComponent("initfs.cpio"))
        try check(prevMarker?.data == Data("prev-marker".utf8), "persistHotSwappedApp must NOT clobber override/previous/")

        let stRevertLKG = try store.revertHotSwappedApp(name: "home", toStock: false, bundled: bundledSrc)
        try check(stRevertLKG.layer == .override, "reverting on custom base should stay override at v2")
        let restoredV2 = try EmulatorCPIO.readEntry(path: "apps/home", from: store.overrideDirectory.appendingPathComponent("initfs.cpio"))
        let restoredTitle = try EmulatorCPIO.readEntry(path: "apps/.home", from: store.overrideDirectory.appendingPathComponent("initfs.cpio"))
        try check(restoredV2?.data == v2Home, "LKG revert must restore pre-hotswap v2Home")
        try check(String(data: restoredTitle?.data ?? Data(), encoding: .utf8)?.contains("home\tV2") == true, "LKG revert must restore v2 title")
        let prevMarkerAfter = try EmulatorCPIO.readEntry(path: "apps/marker", from: store.previousDirectory.appendingPathComponent("initfs.cpio"))
        try check(prevMarkerAfter?.data == Data("prev-marker".utf8), "revertHotSwappedApp must NOT clobber override/previous/")

        // VBM1 appsBound must reject hot-swap initfs persistence cleanly
        let ovV2Data = try Data(contentsOf: ovV2)
        let boundKernel = tmp.appendingPathComponent("bound-kernel.bin")
        try (Data("KB".utf8) + makeMockVBM1Trailer(
            appsBound: true,
            appsDigest: Data(SHA256.hash(data: ovV2Data)),
            appsLen: UInt32(ovV2Data.count)
        )).write(to: boundKernel)
        _ = try store.applyOverride(initfsSource: ovV2, imageSource: boundKernel, description: "bound", bundled: bundledSrc)
        try checkThrows("persistHotSwappedApp must reject VBM1 appsBound overrides") {
            _ = try store.persistHotSwappedApp(name: "home", elfData: customELF1, bundled: bundledSrc)
        }
    }
}
