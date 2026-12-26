// Claude Code CLI bidirectional stream-json client (`claude -p --input-format stream-json --output-format stream-json`)
// conforming to `CloudAgentSession` and sharing `LoopbackMCPServer` + `CloudPathSandbox` (`CloudMCPServer.swift`).
import Foundation

final class ClaudeCode: CloudAgentSession {
    var onDelta: (String, String) -> Void = { _, _ in }
    var onMessage: (String, String) -> Void = { _, _ in }
    var onActivity: (String) -> Void = { _ in }
    var onTool: (String, [String: Any], @escaping ([String: Any]) -> Void) -> Void = { _, _, done in done(["success": false, "contentItems": []]) }
    var onLog: (String) -> Void = { _ in }
    var onProgress: (String) -> Void = { _ in }
    var onTurnEnd: (Bool) -> Void = { _ in }
    var onModels: ([[String: Any]]) -> Void = { _ in }
    var onStop: () -> Void = {}

    private(set) var turnFailure: (info: Any?, message: String)?
    private(set) var thread: String?
    private(set) var activeTurn: String?
    private(set) var model = "sonnet"
    var effort: String?
    private(set) var available: [[String: Any]] = []
    var modelPerTurn = false
    private(set) var accountEmail: String?
    private(set) var clientVersion: String?
    var architecture: String?
    var deniedDirectories: [URL] = []
    var additionalWriteRoots: [URL] = []
    var rpcTimeout: TimeInterval = 30
    var promptTimeout: TimeInterval = 300
    let label: String

    private final class AppQuestionRun {
        let id = UUID()
        var process: Process?
        var stdin: FileHandle?
        var outPipe: Pipe?
        var buffer = Data()
        var turnBuffer = ""
        var sawStreamDelta = false
        var timer: DispatchWorkItem?
        var cancelled = false
        var finished = false
        let done: (String?, String?) -> Void

        init(done: @escaping (String?, String?) -> Void) { self.done = done }

        func retireProcess() {
            timer?.cancel(); timer = nil
            outPipe?.fileHandleForReading.readabilityHandler = nil
            outPipe = nil
            stdin = nil
            if let p = process {
                process = nil
                p.terminationHandler = nil
                AntigravityLogin.terminateProcess(p)
            }
        }
    }

    private var process: Process?
    private var stdin: FileHandle?
    private var mcpServer: LoopbackMCPServer?
    private var appLogin: ClaudeCodeLogin?
    private var activeQuestion: AppQuestionRun?
    private var buffer = Data()
    private var nextReqID = 1
    private var pendingControls: [String: (done: ([String: Any]?, String?) -> Void, timer: DispatchWorkItem)] = [:]
    private var turnTimer: DispatchWorkItem?
    private var activeMessageID = "step-1"
    private var turnBuffer = ""
    private var sawStreamDelta = false
    private var currentModel: String?
    private var currentEffort: String?
    private let workspace: URL
    private let instructions: String
    private let tools: [[String: Any]]
    private let registeredMCPTools: Set<String>
    private let sandbox: String
    private var stopped = false
    private var isAppAnswerer: Bool { label == "apps" }
    private var isBuilder: Bool { label == "builder" }

    var toolMode: CloudPathSandbox.ClaudeToolMode {
        if isAppAnswerer { return .appAnswerer }
        if isBuilder { return .builder }
        return sandbox == "workspace-write" ? .macChatWorkspace : .readOnly
    }

    private static let launchQueue = DispatchQueue(label: "violet.claude.launch", qos: .userInitiated)
    private static let effortOrder = ["low", "medium", "high", "xhigh", "max"]
    private static let liveLock = NSLock()
    private static let liveInstances = NSHashTable<ClaudeCode>.weakObjects()

    static func stopAll() {
        liveLock.lock(); let all = liveInstances.allObjects; liveLock.unlock()
        all.forEach { $0.stop() }
    }

    init(_ label: String, workspace: URL, instructions: String, tools: [[String: Any]], sandbox: String = "workspace-write", effort: String? = "low") {
        self.label = label; self.workspace = workspace; self.instructions = instructions; self.tools = tools
        self.registeredMCPTools = Set(tools.compactMap { $0["name"] as? String })
        self.sandbox = sandbox; self.effort = effort
        Self.liveLock.lock(); Self.liveInstances.add(self); Self.liveLock.unlock()
    }

    deinit { stop() }

    static func cloudBinary() -> String? { ClaudeCodeLogin.binary() }
    func use(model id: String) { model = id }

    static func normalizeModels(from initResponse: [String: Any]) -> [[String: Any]] {
        let raw = initResponse["models"] as? [[String: Any]] ?? []
        let concrete = raw.filter { ($0["value"] as? String) != "default" }
        let entries = concrete.isEmpty ? raw : concrete
        return entries.compactMap { entry -> [String: Any]? in
            guard let id = entry["value"] as? String, !id.isEmpty else { return nil }
            let offered = (entry["supportedEffortLevels"] as? [String] ?? []).filter { effortOrder.contains($0) }
            let efforts = effortOrder.filter(offered.contains)
            let def = efforts.contains("high") ? "high" : (efforts.contains("medium") ? "medium" : efforts.first)
            var d: [String: Any] = [
                "id": id,
                "displayName": (entry["displayName"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? id,
                "description": entry["description"] as? String ?? "",
                "hidden": false,
                "inputModalities": ["text", "image"],
                "supportedReasoningEfforts": efforts.map { ["reasoningEffort": $0] },
            ]
            if let def { d["defaultReasoningEffort"] = def }
            return d
        }
    }

    /// Builds CLI arguments for a Claude Code session. Never embeds MCP bearer credentials in argv.
    func launchArguments(forAppQuestion: Bool = false) -> [String] {
        var args = [
            "-p",
            "--input-format", "stream-json",
            "--output-format", "stream-json",
            "--verbose",
            "--include-partial-messages",
            "--no-session-persistence",
            "--setting-sources", "",
            "--disable-slash-commands",
            "--strict-mcp-config",
            "--mcp-config", #"{"mcpServers":{}}"#,
        ]
        if !instructions.isEmpty { args += ["--system-prompt", instructions] }
        if !model.isEmpty { args += ["--model", model] }
        if let effort, !effort.isEmpty { args += ["--effort", effort] }

        if forAppQuestion || toolMode == .appAnswerer {
            args += ["--permission-prompts", "none", "--tools", ""]
            return args
        }

        args += ["--permission-prompts", "host", "--permission-mode", "manual"]
        switch toolMode {
        case .appAnswerer, .readOnly:
            args += ["--tools", ""]
        case .macChatWorkspace:
            args += ["--tools", "Read,Edit,Write,Glob,Grep"]
            for root in additionalWriteRoots { args += ["--add-dir", root.path] }
            if let settings = sandboxSettingsJSON() { args += ["--settings", settings] }
        case .builder:
            args += ["--tools", "Read,Edit,Write,Glob,Grep,Bash"]
            for root in additionalWriteRoots { args += ["--add-dir", root.path] }
            if let settings = sandboxSettingsJSON() { args += ["--settings", settings] }
        }
        return args
    }

    private func sandboxSettingsJSON() -> String? {
        guard toolMode == .builder || toolMode == .macChatWorkspace else { return nil }
        let roots = CloudPathSandbox.normalizedAuthorizedRoots(workspace: workspace, additionalWriteRoots: additionalWriteRoots)
        let denied = CloudPathSandbox.normalizedDeniedRoots(deniedDirectories: deniedDirectories)
        let settings: [String: Any] = [
            "sandbox": [
                "enabled": true,
                "autoAllowBashIfSandboxed": false,
                "allowUnsandboxedCommands": false,
                "filesystem": [
                    "allowWrite": roots,
                    "denyRead": denied,
                    "allowRead": roots,
                ],
                "network": [
                    "allowedDomains": [String](),
                ],
            ]
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: settings, options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return text
    }

    func start(login: ClaudeCodeLogin, accountOnly: Bool = false, listOnly: Bool = false, account: @escaping (Bool) -> Void, ready: @escaping (String?) -> Void) {
        stopped = false
        appLogin = login
        login.checkStatus { [weak self] st in
            guard let self, !self.stopped else { return }
            self.accountEmail = st.signedIn ? st.email : nil
            account(st.signedIn)
            if accountOnly { return ready(nil) }
            guard st.signedIn else { return ready("Waiting for Claude Code sign-in") }
            // Phone app questions run in a fresh request-scoped process per `ask(...)` call.
            if self.isAppAnswerer { return ready(nil) }
            self.launchProcess(login: login, listOnly: listOnly, ready: ready)
        }
    }

    private func launchProcess(login: ClaudeCodeLogin, listOnly: Bool, ready: @escaping (String?) -> Void) {
        let server: LoopbackMCPServer? = (!listOnly && !isAppAnswerer && !tools.isEmpty)
            ? LoopbackMCPServer(tools: tools) { [weak self] n, a, d in self?.onTool(n, a, d) } : nil
        mcpServer = server
        let startProc = { [weak self] (mcpOk: Bool) in
            guard let self, !self.stopped else { return }
            if server != nil && !mcpOk { return ready("Could not start the local tool bridge for Claude Code.") }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: login.binary)
            p.arguments = self.launchArguments(forAppQuestion: false)
            p.currentDirectoryURL = self.workspace
            var env = login.environment
            if let architecture = self.architecture { env["VIOLET_ARCH"] = architecture }
            p.environment = env
            let inPipe = Pipe(), outPipe = Pipe()
            _ = fcntl(inPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
            p.standardInput = inPipe; p.standardOutput = outPipe; p.standardError = FileHandle.nullDevice
            outPipe.fileHandleForReading.readabilityHandler = { [weak self] h in
                let d = h.availableData
                if d.isEmpty { h.readabilityHandler = nil; return }
                DispatchQueue.main.async { self?.received(d) }
            }
            p.terminationHandler = { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.turnTimer?.cancel(); self.turnTimer = nil
                    self.mcpServer?.stop(); self.mcpServer = nil; self.thread = nil
                    let wasTurn = self.activeTurn != nil; self.activeTurn = nil
                    let pend = self.pendingControls; self.pendingControls.removeAll()
                    pend.values.forEach { $0.timer.cancel(); $0.done(nil, "Claude Code stopped") }
                    if wasTurn && !self.stopped {
                        self.turnFailure = ("turn_failed", "Claude Code stopped")
                        self.onActivity("idle")
                        self.onTurnEnd(false)
                    }
                    if !self.stopped { self.onStop(); self.onLog("Claude Code (\(self.label)) stopped") }
                }
            }
            Self.launchQueue.async { [weak self] in
                do { try p.run() } catch {
                    DispatchQueue.main.async { guard let self, !self.stopped else { return }; ready("Could not start Claude Code: \(error.localizedDescription)") }
                    return
                }
                DispatchQueue.main.async {
                    guard let self, !self.stopped else { p.terminationHandler = nil; AntigravityLogin.terminateProcess(p); return }
                    self.process = p; self.stdin = inPipe.fileHandleForWriting
                    self.currentModel = self.model; self.currentEffort = self.effort
                    self.initializeSession(ready: ready)
                }
            }
        }
        if let server { server.start(ready: startProc) } else { startProc(true) }
    }

    private func initializeSession(ready: @escaping (String?) -> Void) {
        sendControl(["subtype": "initialize"]) { [weak self] resp, err in
            guard let self else { return }
            if let err { return ready(err) }
            let ver = resp?["claude_code_version"] as? String
            self.clientVersion = ver.map { "claude-code \($0)" } ?? "claude-code"
            self.available = Self.normalizeModels(from: resp ?? [:])
            self.thread = UUID().uuidString
            self.onModels(self.available)
            if let server = self.mcpServer {
                guard let servers = server.claudeServersConfig else {
                    return ready("Could not configure the private tool bridge for Claude Code.")
                }
                self.sendControl(["subtype": "mcp_set_servers", "servers": servers]) { [weak self] mcpResp, mcpErr in
                    guard let self else { return }
                    if let mcpErr { return ready("Could not attach Violet tools to Claude Code: \(mcpErr)") }
                    if let errors = mcpResp?["errors"] as? [String: Any], !errors.isEmpty {
                        return ready("Could not attach Violet tools to Claude Code.")
                    }
                    self.onLog("Claude Code \(self.label): \(self.model) (\(self.available.count) models)")
                    ready(nil)
                }
                return
            }
            self.onLog("Claude Code \(self.label): \(self.model) (\(self.available.count) models)")
            ready(nil)
        }
    }

    func say(_ text: String, refused: (() -> Void)? = nil) {
        guard thread != nil else { return }
        if activeTurn != nil { refused?(); return }
        onActivity("thinking"); turnFailure = nil; turnBuffer = ""; sawStreamDelta = false
        let turnID = UUID().uuidString; activeTurn = turnID; activeMessageID = turnID
        let sendPrompt = { [weak self] in
            guard let self, self.activeTurn == turnID else { return }
            self.armTurnTimeout(turnID: turnID)
            self.write([
                "type": "user",
                "message": ["role": "user", "content": [["type": "text", "text": text]]],
            ])
        }
        let applyEffortThenSend = { [weak self] in
            guard let self, self.activeTurn == turnID else { return }
            if let effort = self.effort, !effort.isEmpty, effort != self.currentEffort {
                self.sendControl(["subtype": "apply_flag_settings", "settings": ["effortLevel": effort]]) { [weak self] _, _ in
                    guard let self, self.activeTurn == turnID else { return }
                    self.currentEffort = effort
                    sendPrompt()
                }
            } else { sendPrompt() }
        }
        if !model.isEmpty, model != currentModel {
            sendControl(["subtype": "set_model", "model": model]) { [weak self] _, err in
                guard let self, self.activeTurn == turnID else { return }
                if let err {
                    self.activeTurn = nil; self.turnFailure = (Self.classifyError(err), err)
                    self.onActivity("idle"); return self.onTurnEnd(false)
                }
                self.currentModel = self.model
                applyEffortThenSend()
            }
        } else { applyEffortThenSend() }
    }

    /// Runs one isolated phone-app question in a dedicated request-scoped `claude -p` process
    /// with `--tools ""`, `--permission-prompts none`, and `--no-session-persistence`.
    /// Cancelling or completing retires the process immediately so no state or late result can leak across requests.
    func ask(_ input: [[String: Any]], schema: [String: Any]?, done: @escaping (String?, String?) -> Void) -> () -> Void {
        retireActiveQuestion(error: nil)
        guard !stopped, let login = appLogin else {
            done(nil, "Claude Code is not ready.")
            return {}
        }
        let run = AppQuestionRun(done: done)
        activeQuestion = run
        let blocks: [[String: Any]] = input.compactMap { item in
            if item["type"] as? String == "text", let t = item["text"] as? String { return ["type": "text", "text": t] }
            if item["type"] as? String == "image", let u = item["url"] as? String, u.hasPrefix("data:"), let c = u.firstIndex(of: ",") {
                let mime = String(u[u.index(u.startIndex, offsetBy: 5) ..< c]).split(separator: ";").first.map(String.init) ?? "image/jpeg"
                return ["type": "image", "source": ["type": "base64", "media_type": mime, "data": String(u[u.index(after: c)...])]]
            }
            return nil
        }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: login.binary)
        p.arguments = launchArguments(forAppQuestion: true)
        p.currentDirectoryURL = workspace
        var env = login.environment
        if let architecture { env["VIOLET_ARCH"] = architecture }
        p.environment = env
        let inPipe = Pipe(), outPipe = Pipe()
        _ = fcntl(inPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        p.standardInput = inPipe; p.standardOutput = outPipe; p.standardError = FileHandle.nullDevice
        run.outPipe = outPipe

        let finish: (String?, String?) -> Void = { [weak self, weak run] text, error in
            guard let run, !run.finished else { return }
            run.finished = true
            let wasCancelled = run.cancelled
            run.retireProcess()
            if let self, self.activeQuestion === run { self.activeQuestion = nil }
            guard !wasCancelled else { return }
            run.done(text, error)
        }

        outPipe.fileHandleForReading.readabilityHandler = { [weak self, weak run] h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            DispatchQueue.main.async {
                guard let self, let run, !run.cancelled, !run.finished, self.activeQuestion === run else { return }
                self.receivedQuestionData(d, for: run, finish: finish)
            }
        }
        p.terminationHandler = { [weak self, weak run] _ in
            DispatchQueue.main.async {
                guard let self, let run, !run.cancelled, !run.finished, self.activeQuestion === run else { return }
                finish(nil, "Claude Code stopped")
            }
        }

        let timer = DispatchWorkItem { [weak self, weak run] in
            guard let self, let run, !run.cancelled, !run.finished, self.activeQuestion === run else { return }
            finish(nil, "Claude Code request timed out")
        }
        run.timer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + promptTimeout, execute: timer)

        Self.launchQueue.async { [weak self, weak run] in
            do { try p.run() } catch {
                DispatchQueue.main.async {
                    guard let run, !run.cancelled, !run.finished else { return }
                    finish(nil, "Could not start Claude Code: \(error.localizedDescription)")
                }
                return
            }
            DispatchQueue.main.async {
                guard let self, let run, !self.stopped, !run.cancelled, !run.finished, self.activeQuestion === run else {
                    p.terminationHandler = nil
                    outPipe.fileHandleForReading.readabilityHandler = nil
                    AntigravityLogin.terminateProcess(p)
                    return
                }
                run.process = p
                run.stdin = inPipe.fileHandleForWriting
                let initReq: [String: Any] = ["type": "control_request", "request_id": "app-init", "request": ["subtype": "initialize"]]
                let userMsg: [String: Any] = ["type": "user", "message": ["role": "user", "content": blocks]]
                for payload in [initReq, userMsg] {
                    if let d = try? JSONSerialization.data(withJSONObject: payload) {
                        try? run.stdin?.write(contentsOf: d + Data("\n".utf8))
                    }
                }
            }
        }

        return { [weak self, weak run] in
            guard let run else { return }
            run.cancelled = true
            run.finished = true
            run.retireProcess()
            if let self, self.activeQuestion === run { self.activeQuestion = nil }
        }
    }

    private func receivedQuestionData(_ d: Data, for run: AppQuestionRun, finish: @escaping (String?, String?) -> Void) {
        run.buffer.append(d)
        while let nl = run.buffer.firstIndex(of: 0x0a) {
            let line = run.buffer[run.buffer.startIndex ..< nl]
            run.buffer.removeSubrange(run.buffer.startIndex ... nl)
            guard !run.cancelled, !run.finished, activeQuestion === run else { return }
            guard let e = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
                  let type = e["type"] as? String else { continue }
            switch type {
            case "control_request":
                // App questions have zero tools; explicitly deny any unexpected tool/control callback.
                if let id = e["request_id"] as? String {
                    let req = e["request"] as? [String: Any] ?? [:]
                    let payload: [String: Any] = (req["subtype"] as? String) == "can_use_tool"
                        ? ["type": "control_response", "response": ["subtype": "success", "request_id": id,
                                                                    "response": ["behavior": "deny", "message": "Denied by Violet app-question sandbox."]]]
                        : ["type": "control_response", "response": ["subtype": "error", "request_id": id, "error": "Unsupported control request"]]
                    if let data = try? JSONSerialization.data(withJSONObject: payload) {
                        try? run.stdin?.write(contentsOf: data + Data("\n".utf8))
                    }
                }
            case "stream_event":
                if let event = e["event"] as? [String: Any],
                   event["type"] as? String == "content_block_delta",
                   let delta = event["delta"] as? [String: Any],
                   delta["type"] as? String == "text_delta",
                   let text = delta["text"] as? String, !text.isEmpty {
                    run.sawStreamDelta = true
                    run.turnBuffer += text
                }
            case "assistant":
                if !run.sawStreamDelta, let message = e["message"] as? [String: Any],
                   let blocks = message["content"] as? [[String: Any]] {
                    let text = blocks.compactMap { ($0["type"] as? String) == "text" ? ($0["text"] as? String) : nil }.joined()
                    if !text.isEmpty { run.turnBuffer = text }
                }
            case "result":
                let isError = (e["is_error"] as? Bool) == true || ((e["subtype"] as? String)?.hasPrefix("error") == true)
                let resultText = e["result"] as? String
                if isError {
                    let errorMsg = (e["errors"] as? [String])?.first ?? resultText ?? "Claude Code turn failed"
                    finish(nil, errorMsg)
                } else {
                    finish(run.turnBuffer.isEmpty ? (resultText ?? "") : run.turnBuffer, nil)
                }
                return
            default:
                break
            }
        }
    }

    private func retireActiveQuestion(error: String?) {
        guard let run = activeQuestion else { return }
        activeQuestion = nil
        let shouldNotify = !run.cancelled && !run.finished && error != nil
        run.cancelled = (error == nil)
        run.finished = true
        run.retireProcess()
        if shouldNotify { run.done(nil, error) }
    }

    private func armTurnTimeout(turnID: String) {
        turnTimer?.cancel()
        let timer = DispatchWorkItem { [weak self] in
            guard let self, self.activeTurn == turnID else { return }
            self.turnTimer = nil
            self.interrupt()
            self.activeTurn = nil
            self.turnFailure = ("turn_failed", "Claude Code request timed out")
            self.onActivity("idle")
            self.onTurnEnd(false)
        }
        turnTimer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + promptTimeout, execute: timer)
    }

    func interrupt() {
        guard thread != nil, activeTurn != nil else { return }
        let id = "int-\(nextReqID)"; nextReqID += 1
        write(["type": "control_request", "request_id": id, "request": ["subtype": "interrupt"]])
    }

    func stop() {
        stopped = true; turnTimer?.cancel(); turnTimer = nil
        mcpServer?.stop(); mcpServer = nil; stdin = nil
        let orphaned = pendingControls; pendingControls.removeAll()
        orphaned.values.forEach { $0.timer.cancel(); $0.done(nil, "Claude Code stopped") }
        retireActiveQuestion(error: "Claude Code stopped")
        if let p = process { process = nil; AntigravityLogin.terminateProcess(p) }
        thread = nil; activeTurn = nil
    }

    static func classifyError(_ message: String) -> String {
        let l = message.lowercased()
        if l.contains("unauthenticated") || l.contains("not logged in") || l.contains("not signed in")
            || l.contains("invalid api key") || l.contains("authentication") || l.contains("login") {
            return "claude_login_required"
        }
        if l.contains("model") && (l.contains("not found") || l.contains("unavailable") || l.contains("unsupported") || l.contains("not available")) {
            return "model_unavailable"
        }
        if l.contains("usage limit") || l.contains("credit") || l.contains("quota") || l.contains("billing") { return "usage_limit" }
        if l.contains("rate limit") || l.contains("429") || l.contains("too many requests") { return "rate_limit" }
        if l.contains("overloaded") || l.contains("529") || l.contains("503") { return "overloaded" }
        if l.contains("context") && (l.contains("length") || l.contains("limit") || l.contains("exceeded") || l.contains("too long")) { return "chat_too_long" }
        return "turn_failed"
    }

    private func write(_ o: [String: Any]) {
        guard let d = try? JSONSerialization.data(withJSONObject: o) else { return }
        try? stdin?.write(contentsOf: d + Data("\n".utf8))
    }

    private func sendControl(_ request: [String: Any], timeout: TimeInterval? = nil, _ done: @escaping ([String: Any]?, String?) -> Void) {
        let id = "req-\(nextReqID)"; nextReqID += 1
        let subtype = request["subtype"] as? String ?? "control"
        let timer = DispatchWorkItem { [weak self] in
            guard let self, let e = self.pendingControls.removeValue(forKey: id) else { return }
            e.done(nil, "Claude Code request timed out (\(subtype))")
        }
        pendingControls[id] = (done, timer)
        DispatchQueue.main.asyncAfter(deadline: .now() + (timeout ?? rpcTimeout), execute: timer)
        write(["type": "control_request", "request_id": id, "request": request])
    }

    private func received(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0a) {
            let line = buffer[buffer.startIndex ..< nl]
            buffer.removeSubrange(buffer.startIndex ... nl)
            if let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any] { handle(o) }
        }
    }

    private func handle(_ e: [String: Any]) {
        guard let type = e["type"] as? String else { return }
        switch type {
        case "control_response":
            guard let r = e["response"] as? [String: Any], let id = r["request_id"] as? String,
                  let entry = pendingControls.removeValue(forKey: id) else { return }
            entry.timer.cancel()
            if (r["subtype"] as? String) == "error" {
                entry.done(nil, (r["error"] as? String) ?? "Claude Code control request failed")
            } else {
                entry.done(r["response"] as? [String: Any], nil)
            }
        case "control_request":
            guard let id = e["request_id"] as? String, let req = e["request"] as? [String: Any] else { return }
            handleControlRequest(id: id, request: req)
        case "system":
            if let sid = e["session_id"] as? String, !sid.isEmpty { thread = sid }
        case "stream_event":
            handleStreamEvent(e["event"] as? [String: Any] ?? [:])
        case "assistant":
            handleAssistantMessage(e["message"] as? [String: Any] ?? [:])
        case "result":
            handleResult(e)
        default:
            break
        }
    }

    private func handleControlRequest(id: String, request: [String: Any]) {
        let subtype = request["subtype"] as? String ?? ""
        guard subtype == "can_use_tool" else {
            write(["type": "control_response", "response": ["subtype": "error", "request_id": id, "error": "Unsupported control request"]])
            return
        }
        let toolName = (request["tool_name"] as? String) ?? (request["toolName"] as? String) ?? ""
        let input = request["input"] as? [String: Any] ?? [:]
        let allowed = CloudPathSandbox.authorizeClaudeTool(
            name: toolName,
            input: input,
            mode: toolMode,
            registeredMCPTools: registeredMCPTools,
            workspace: workspace,
            additionalWriteRoots: additionalWriteRoots,
            deniedDirectories: deniedDirectories
        )
        let decision: [String: Any] = allowed
            ? ["behavior": "allow", "updatedInput": input]
            : ["behavior": "deny", "message": "Denied by Violet sandbox."]
        write(["type": "control_response", "response": ["subtype": "success", "request_id": id, "response": decision]])
    }

    private func handleStreamEvent(_ event: [String: Any]) {
        let kind = event["type"] as? String ?? ""
        if kind == "content_block_delta", let delta = event["delta"] as? [String: Any],
           delta["type"] as? String == "text_delta", let text = delta["text"] as? String, !text.isEmpty {
            sawStreamDelta = true
            turnBuffer += text
            onDelta(activeMessageID, text)
        } else if kind == "content_block_start", let block = event["content_block"] as? [String: Any],
                  block["type"] as? String == "tool_use", let name = block["name"] as? String, !name.isEmpty {
            onProgress(name)
            if isBuilder { onActivity("building") }
        }
    }

    private func handleAssistantMessage(_ message: [String: Any]) {
        guard !sawStreamDelta, let blocks = message["content"] as? [[String: Any]] else { return }
        let text = blocks.compactMap { b -> String? in
            (b["type"] as? String) == "text" ? (b["text"] as? String) : nil
        }.joined()
        if !text.isEmpty { turnBuffer = text }
    }

    private func handleResult(_ e: [String: Any]) {
        turnTimer?.cancel(); turnTimer = nil
        let isError = (e["is_error"] as? Bool) == true || ((e["subtype"] as? String)?.hasPrefix("error") == true)
        let resultText = e["result"] as? String
        let errorMsg = (e["errors"] as? [String])?.first ?? (isError ? resultText : nil) ?? "Claude Code turn failed"
        guard activeTurn != nil else { return }
        activeTurn = nil; onActivity("idle")
        if isError {
            turnFailure = (Self.classifyError(errorMsg), errorMsg)
            onLog("Claude Code \(label) turn failed: \(errorMsg)")
            return onTurnEnd(false)
        }
        let final = turnBuffer.isEmpty ? (resultText ?? "") : turnBuffer
        if !final.isEmpty { onMessage(activeMessageID, final) }
        onTurnEnd(true)
    }
}
