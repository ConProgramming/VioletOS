import Foundation

/// Claude Code CLI (`claude`) discovery, status check, and sign-in lifecycle.
struct ClaudeCodeLogin: Equatable {
    static let installURL = URL(string: "https://code.claude.com/docs/en/setup#install-claude-code")!
    let binary: String
    private static let searchPaths = [NSHomeDirectory() + "/.local/bin/claude", "/opt/homebrew/bin/claude", "/usr/local/bin/claude"]
    private static let extraPath = NSHomeDirectory() + "/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

    struct Status: Equatable { let signedIn: Bool; let email: String? }

    var environment: [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = [Self.extraPath, env["PATH"]].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ":")
        for key in ["SSH_CLIENT", "SSH_TTY", "SSH_CONNECTION", "BROWSER"] { env.removeValue(forKey: key) }
        return env
    }

    static func binary(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        bundle: URL = Bundle.main.bundleURL,
        installed: [String] = searchPaths,
        isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) -> String? {
        let override = environment["VIOLET_CLAUDE_BIN"].map { [$0] } ?? []
        let bundled = [bundle.appendingPathComponent("Contents/Helpers/claude").path]
        let onPath = (environment["PATH"] ?? "").split(separator: ":").map { "\($0)/claude" }
        return (override + bundled + installed + onPath).first { $0.hasPrefix("/") && isExecutable($0) }
    }

    static func parseStatus(_ output: String, exitCode: Int32 = 0) -> Status {
        let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
        if let start = trimmed.firstIndex(of: "{"), let end = trimmed.lastIndex(of: "}"), start <= end,
           let data = String(trimmed[start...end]).data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let loggedIn = (json["loggedIn"] as? Bool) == true
            guard loggedIn else { return Status(signedIn: false, email: nil) }
            let email = (json["email"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (json["orgName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (json["authMethod"] as? String).flatMap { ($0.isEmpty || $0 == "none") ? nil : $0 }
            return Status(signedIn: true, email: email)
        }
        guard exitCode == 0 else { return Status(signedIn: false, email: nil) }
        return Status(signedIn: false, email: nil)
    }

    func checkStatus(timeout: TimeInterval = 15, completion: @escaping (Status) -> Void) {
        let bin = binary, env = environment
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: bin)
            p.arguments = ["auth", "status"]
            p.environment = env
            let out = Pipe()
            p.standardOutput = out
            p.standardError = FileHandle.nullDevice
            let killer = DispatchWorkItem { AntigravityLogin.terminateProcess(p, graceSeconds: 0.5) }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout, execute: killer)
            do {
                try p.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                killer.cancel()
                var st = Self.parseStatus(String(data: data, encoding: .utf8) ?? "", exitCode: p.terminationStatus)
                if !st.signedIn, let key = env["ANTHROPIC_API_KEY"], !key.isEmpty { st = Status(signedIn: true, email: "anthropic-api-key") }
                DispatchQueue.main.async { completion(st) }
            } catch {
                killer.cancel()
                DispatchQueue.main.async { completion(Status(signedIn: false, email: nil)) }
            }
        }
    }

    func logout(completion: (() -> Void)? = nil) {
        let bin = binary, env = environment
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: bin)
            p.arguments = ["auth", "logout"]
            p.environment = env
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try? p.run()
            p.waitUntilExit()
            DispatchQueue.main.async { completion?() }
        }
    }
}

/// Claude Code sign-in in the default browser via `claude auth login`.
/// Captures the automatic localhost callback URL passed to `BROWSER` (instead of the manual
/// stdout fallback URL) and keeps stdin open so the user can submit an authentication code
/// if Claude's web page ever falls back to showing one.
final class ClaudeCodeSignIn {
    enum Outcome: Equatable { case signedIn(already: Bool, email: String?), canceled, failed(String) }
    enum Failure {
        static let didNotFinish = "Claude Code sign-in didn’t finish. Try again."
        static let invalidCode = "That authentication code wasn’t accepted. Try signing in again."
        static let browser = "Couldn’t open your browser. Try again."
        static let start = "Couldn’t start Claude Code sign-in. Make sure `claude` is installed and try again."
        static let timedOut = "Sign-in took too long. Try again."
    }
    static let handoff = "Finish signing in to Claude Code in your browser, then come back here."

    let login: ClaudeCodeLogin
    private let timeout: TimeInterval
    private let browserCaptureGrace: TimeInterval
    private let openBrowser: (URL) -> Bool
    var onBrowserOpened: () -> Void = {}
    var onManualCodeAvailable: (Bool) -> Void = { _ in }

    private var process: Process?
    private var stdinPipe: Pipe?
    private var helperDir: URL?
    private var capturedURLFile: URL?
    private var pollTimer: DispatchSourceTimer?
    private var stdoutFallbackWork: DispatchWorkItem?
    private var outBuffer = Data()
    private var openedURL = false
    private var promptedForCode = false
    private var manualCodeAdvertised = false
    private var submittedManualCode = false
    private var completion: ((Outcome) -> Void)?
    private var deadline: DispatchWorkItem?
    private var canceled = false

    init(
        login: ClaudeCodeLogin,
        timeout: TimeInterval = 15 * 60,
        browserCaptureGrace: TimeInterval = 0.6,
        openBrowser: @escaping (URL) -> Bool = { _ in true }
    ) {
        self.login = login
        self.timeout = timeout
        self.browserCaptureGrace = browserCaptureGrace
        self.openBrowser = openBrowser
    }

    deinit { cleanupHelperDir() }

    var active: Bool { completion != nil }
    var canSubmitCode: Bool { active && openedURL && stdinPipe != nil && process?.isRunning == true }

    func start(_ completion: @escaping (Outcome) -> Void) {
        precondition(self.completion == nil, "one sign-in at a time")
        self.completion = completion
        canceled = false
        openedURL = false
        promptedForCode = false
        manualCodeAdvertised = false
        submittedManualCode = false
        outBuffer.removeAll()
        login.checkStatus { [weak self] st in
            guard let self, self.active else { return }
            if st.signedIn { return self.finish(.signedIn(already: true, email: st.email)) }
            self.launchBrowserLogin()
        }
    }

    func cancel() { guard active else { return }; canceled = true; finish(.canceled) }

    /// Sends a one-time authentication code directly to the active `claude auth login` stdin pipe.
    /// Never logs, stores, or persists the code.
    @discardableResult
    func submitCode(_ rawCode: String) -> Bool {
        guard canSubmitCode, let pipe = stdinPipe else { return false }
        let trimmed = rawCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("\n"), !trimmed.contains("\r"), !trimmed.contains("\0") else {
            return false
        }
        guard let payload = (trimmed + "\n").data(using: .utf8) else { return false }
        do {
            try pipe.fileHandleForWriting.write(contentsOf: payload)
            submittedManualCode = true
            return true
        } catch {
            return false
        }
    }

    private func prepareBrowserShim() -> (script: URL, urlFile: URL)? {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("violet-claude-login-\(UUID().uuidString)")
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            let script = dir.appendingPathComponent("capture-browser.sh")
            let urlFile = dir.appendingPathComponent("browser-url.txt")
            let body = """
            #!/bin/sh
            umask 077
            printf '%s\\n' "$1" > "$VIOLET_CLAUDE_BROWSER_OUT.tmp" && mv "$VIOLET_CLAUDE_BROWSER_OUT.tmp" "$VIOLET_CLAUDE_BROWSER_OUT"
            """
            try Data(body.utf8).write(to: script)
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
            helperDir = dir
            capturedURLFile = urlFile
            return (script, urlFile)
        } catch {
            try? fm.removeItem(at: dir)
            return nil
        }
    }

    private func cleanupHelperDir() {
        capturedURLFile = nil
        if let dir = helperDir {
            helperDir = nil
            try? FileManager.default.removeItem(at: dir)
        }
    }

    private func launchBrowserLogin() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: login.binary)
        p.arguments = ["auth", "login"]
        var env = login.environment
        if let shim = prepareBrowserShim() {
            env["BROWSER"] = shim.script.path
            env["VIOLET_CLAUDE_BROWSER_OUT"] = shim.urlFile.path
        } else {
            env["BROWSER"] = "/usr/bin/true"
        }
        p.environment = env
        let inPipe = Pipe(), outPipe = Pipe()
        _ = fcntl(inPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        p.standardInput = inPipe; p.standardOutput = outPipe; p.standardError = outPipe
        outPipe.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            DispatchQueue.main.async { self?.handleOutput(d) }
        }
        p.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                outPipe.fileHandleForReading.readabilityHandler = nil
                guard let self, self.process === proc else { return }
                self.process = nil; self.stdinPipe = nil
                if self.canceled { return }
                guard proc.terminationStatus == 0 else {
                    return self.finish(.failed(self.submittedManualCode ? Failure.invalidCode : Failure.didNotFinish))
                }
                self.login.checkStatus { [weak self] st in
                    guard let self, self.active else { return }
                    self.finish(st.signedIn ? .signedIn(already: false, email: st.email) : .failed(Failure.didNotFinish))
                }
            }
        }
        do { try p.run() } catch {
            outPipe.fileHandleForReading.readabilityHandler = nil
            cleanupHelperDir()
            return finish(.failed(Failure.start))
        }
        process = p; stdinPipe = inPipe
        startCapturedURLPoller()
        let timer = DispatchWorkItem { [weak self] in self?.finish(.failed(Failure.timedOut)) }
        deadline = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: timer)
    }

    private func startCapturedURLPoller() {
        guard capturedURLFile != nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + .milliseconds(30), repeating: .milliseconds(50))
        timer.setEventHandler { [weak self] in
            self?.consumeCapturedBrowserURL()
        }
        pollTimer = timer
        timer.resume()
    }

    @discardableResult
    private func consumeCapturedBrowserURL() -> Bool {
        guard active, !openedURL, let urlFile = capturedURLFile else { return false }
        guard let raw = try? String(contentsOf: urlFile, encoding: .utf8) else { return false }
        try? FileManager.default.removeItem(at: urlFile)
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty else { return false }
        openCapturedURL(url)
        return true
    }

    private func openCapturedURL(_ url: URL) {
        guard active, !openedURL else { return }
        openedURL = true
        pollTimer?.cancel(); pollTimer = nil
        stdoutFallbackWork?.cancel(); stdoutFallbackWork = nil
        guard openBrowser(url) else { return finish(.failed(Failure.browser)) }
        onBrowserOpened()
        advertiseManualCodeIfReady()
    }

    private func advertiseManualCodeIfReady() {
        guard active, openedURL, !manualCodeAdvertised, canSubmitCode else { return }
        if promptedForCode || !outBuffer.isEmpty {
            manualCodeAdvertised = true
            onManualCodeAvailable(true)
        }
    }

    private func handleOutput(_ chunk: Data) {
        guard active else { return }
        outBuffer.append(chunk)
        let text = String(data: outBuffer, encoding: .utf8) ?? ""
        if text.localizedCaseInsensitiveContains("paste code") {
            promptedForCode = true
        }
        if consumeCapturedBrowserURL() { return }
        if openedURL {
            advertiseManualCodeIfReady()
            return
        }
        // Only fall back to stdout URL if BROWSER wasn't invoked within the grace window
        // (real `claude auth login` invokes BROWSER with the automatic localhost callback URL
        // and prints the manual code-paste URL to stdout).
        guard stdoutFallbackWork == nil, AntigravitySignIn.extractAuthURL(from: text) != nil else { return }
        let fallback = DispatchWorkItem { [weak self] in
            guard let self, self.active, !self.openedURL else { return }
            if self.consumeCapturedBrowserURL() { return }
            let latest = String(data: self.outBuffer, encoding: .utf8) ?? ""
            if let url = AntigravitySignIn.extractAuthURL(from: latest),
               url.scheme?.lowercased() == "https" {
                self.openCapturedURL(url)
            }
        }
        stdoutFallbackWork = fallback
        DispatchQueue.main.asyncAfter(deadline: .now() + browserCaptureGrace, execute: fallback)
    }

    private func finish(_ outcome: Outcome) {
        guard let completion else { return }
        self.completion = nil
        pollTimer?.cancel(); pollTimer = nil
        stdoutFallbackWork?.cancel(); stdoutFallbackWork = nil
        deadline?.cancel(); deadline = nil
        outBuffer.removeAll()
        stdinPipe = nil
        cleanupHelperDir()
        if manualCodeAdvertised {
            manualCodeAdvertised = false
            onManualCodeAvailable(false)
        }
        if let p = process { process = nil; AntigravityLogin.terminateProcess(p) }
        completion(outcome)
    }
}
