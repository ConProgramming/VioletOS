// Host tests for Claude Code CLI discovery, auth JSON parsing, stream-json session normalization,
// loopback HTTP MCP tool round-trips, can_use_tool sandbox enforcement, ModelSelection isolation,
// CloudProviderDefault / AppBuilderChoice routing, and HandsetModelPickerPolicy.
import Foundation

@main
enum ClaudeCodeHost {
    private static func expect(_ condition: @autoclosure () -> Bool, _ message: String, line: UInt = #line) {
        if !condition() {
            fputs("FAIL [line \(line)]: \(message)\n", stderr)
            exit(1)
        }
    }

    static func main() {
        testLoginParsingAndDiscovery()
        testBrowserCallbackCaptureAndManualCodeFallback()
        testModelNormalizationAndSelection()
        testCrossAccountBoundaryIsolation()
        testHandsetPickerAndBuilderChoice()
        testAccountGenerationAndBuilderLifetime()
        testWorkspaceAndToolConfinement()
        testMCPPrivateTransportAndCredentialRetirement()
        testCrossAppQuestionIsolationAndCancelRetirement()
        testLiveStreamJSONAgainstFakeServer()
        testRPCTimeoutAndCleanup()
        print("ClaudeCodeHost: ok")
    }

    private static func testLoginParsingAndDiscovery() {
        expect(
            ClaudeCodeLogin.installURL.absoluteString == "https://code.claude.com/docs/en/setup#install-claude-code",
            "installURL links directly to the Claude Code CLI setup instructions"
        )
        let signedIn = ClaudeCodeLogin.parseStatus(#"{"loggedIn":true,"email":"alice@example.com","authMethod":"claude.ai"}"#, exitCode: 0)
        expect(signedIn == ClaudeCodeLogin.Status(signedIn: true, email: "alice@example.com"), "parses loggedIn JSON with email")

        let orgFallback = ClaudeCodeLogin.parseStatus(#"{"loggedIn":true,"orgName":"Acme Corp","authMethod":"api_key"}"#, exitCode: 0)
        expect(orgFallback == ClaudeCodeLogin.Status(signedIn: true, email: "Acme Corp"), "falls back to orgName when email absent")

        let signedOut = ClaudeCodeLogin.parseStatus(#"{"loggedIn":false,"authMethod":"none"}"#, exitCode: 1)
        expect(!signedOut.signedIn && signedOut.email == nil, "loggedIn:false is signed out")

        let found = ClaudeCodeLogin.binary(
            environment: ["VIOLET_CLAUDE_BIN": "/custom/bin/claude"],
            installed: [],
            isExecutable: { $0 == "/custom/bin/claude" }
        )
        expect(found == "/custom/bin/claude", "VIOLET_CLAUDE_BIN override wins")
    }

    private static func testBrowserCallbackCaptureAndManualCodeFallback() {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("violet-claude-signin-\(UUID().uuidString)")
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let stateFile = root.appendingPathComponent("signed-in-email.txt")
        let fakeLogin = root.appendingPathComponent("fake-claude-login.py")
        let script = """
        #!/usr/bin/env python3
        import json, os, pathlib, subprocess, sys, time
        state = pathlib.Path(\(String(reflecting: stateFile.path)))
        if sys.argv[1:3] == ["auth", "status"]:
            if state.exists():
                print(json.dumps({"loggedIn": True, "email": state.read_text().strip(), "authMethod": "claude.ai"}))
                sys.exit(0)
            print(json.dumps({"loggedIn": False, "authMethod": "none"}))
            sys.exit(1)
        if sys.argv[1:3] == ["auth", "login"]:
            mode = os.environ.get("FAKE_LOGIN_MODE", "auto")
            auto_url = "https://claude.ai/oauth/authorize?code=true&redirect_uri=http%3A%2F%2Flocalhost%3A61234%2Fcallback&state=auto123"
            browser = os.environ.get("BROWSER")
            if browser:
                subprocess.run([browser, auto_url], check=False)
            print("Opening browser to sign in…", flush=True)
            print("If the browser didn't open, visit:", flush=True)
            print("https://claude.ai/oauth/authorize?z-manual-fallback", flush=True)
            print("Paste code here if prompted > ", end="", flush=True)
            if mode == "auto":
                time.sleep(0.2)
                state.write_text("auto-callback@example.com")
                sys.exit(0)
            line = sys.stdin.readline().strip()
            if line == "valid-code#state123":
                state.write_text("manual-code@example.com")
                sys.exit(0)
            print("Couldn't log in: That code wasn't accepted.", flush=True)
            sys.exit(1)
        """
        try! Data(script.utf8).write(to: fakeLogin)
        try! fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeLogin.path)

        // 1. Automatic browser callback: must open the BROWSER localhost callback URL, NOT the manual stdout fallback URL.
        setenv("FAKE_LOGIN_MODE", "auto", 1)
        defer { unsetenv("FAKE_LOGIN_MODE") }
        var openedURLs: [URL] = []
        var autoOutcome: ClaudeCodeSignIn.Outcome?
        let autoAttempt = ClaudeCodeSignIn(login: ClaudeCodeLogin(binary: fakeLogin.path)) { url in
            openedURLs.append(url)
            return true
        }
        autoAttempt.start { autoOutcome = $0 }
        let d1 = Date().addingTimeInterval(6)
        while autoOutcome == nil && Date() < d1 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        expect(openedURLs.count == 1, "opened exactly one browser URL")
        expect(openedURLs.first?.absoluteString.contains("localhost%3A61234%2Fcallback") == true, "opened automatic localhost callback URL: \(openedURLs.first?.absoluteString ?? "nil")")
        expect(openedURLs.first?.absoluteString.contains("z-manual-fallback") == false, "did not open manual stdout fallback URL")
        expect(autoOutcome == .signedIn(already: false, email: "auto-callback@example.com"), "automatic browser callback completed sign-in: \(String(describing: autoOutcome))")

        // 2. Manual authentication-code fallback on the same login attempt.
        try? fm.removeItem(at: stateFile)
        setenv("FAKE_LOGIN_MODE", "manual", 1)
        var manualOffered = false
        var manualOutcome: ClaudeCodeSignIn.Outcome?
        let manualAttempt = ClaudeCodeSignIn(login: ClaudeCodeLogin(binary: fakeLogin.path)) { _ in true }
        manualAttempt.onManualCodeAvailable = { available in
            if available { manualOffered = true }
        }
        manualAttempt.start { manualOutcome = $0 }
        let d2 = Date().addingTimeInterval(6)
        while !manualOffered && Date() < d2 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        expect(manualOffered, "advertised manual code entry once CLI prompted")
        expect(!manualAttempt.submitCode("   "), "rejects empty code")
        expect(!manualAttempt.submitCode("line1\nline2"), "rejects multiline code")
        expect(manualAttempt.submitCode("  valid-code#state123  "), "submits trimmed one-time code to active stdin pipe")
        let d3 = Date().addingTimeInterval(6)
        while manualOutcome == nil && Date() < d3 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        expect(manualOutcome == .signedIn(already: false, email: "manual-code@example.com"), "manual code completed sign-in on same attempt: \(String(describing: manualOutcome))")

        // 3. Invalid manual code fails cleanly with invalidCode message (never echoing the secret code).
        try? fm.removeItem(at: stateFile)
        var badOffered = false
        var badOutcome: ClaudeCodeSignIn.Outcome?
        let badAttempt = ClaudeCodeSignIn(login: ClaudeCodeLogin(binary: fakeLogin.path)) { _ in true }
        badAttempt.onManualCodeAvailable = { if $0 { badOffered = true } }
        badAttempt.start { badOutcome = $0 }
        let d4 = Date().addingTimeInterval(6)
        while !badOffered && Date() < d4 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        expect(badAttempt.submitCode("secret-wrong-code"), "submits wrong code to CLI")
        let d5 = Date().addingTimeInterval(6)
        while badOutcome == nil && Date() < d5 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        expect(badOutcome == .failed(ClaudeCodeSignIn.Failure.invalidCode), "bad code reports invalidCode failure without leaking code: \(String(describing: badOutcome))")
    }

    private static func testModelNormalizationAndSelection() {
        let initResponse: [String: Any] = [
            "claude_code_version": "2.1.351",
            "models": [
                ["value": "default", "displayName": "Default (recommended)", "supportedEffortLevels": ["low", "medium", "high"]],
                ["value": "opus", "displayName": "Opus", "description": "Opus 5.5", "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"]],
                ["value": "sonnet", "displayName": "Sonnet", "description": "Sonnet 5.5", "supportedEffortLevels": ["low", "medium", "high"]],
                ["value": "haiku", "displayName": "Haiku", "description": "Haiku 5.5", "supportedEffortLevels": ["low", "medium"]],
            ],
        ]
        let rows = ClaudeCode.normalizeModels(from: initResponse)
        let models = CatalogModel.list(rows)
        expect(models.count == 3, "filters synthetic 'default' entry when concrete models exist")
        expect(models[0].id == "opus" && models[0].efforts == ["low", "medium", "high", "xhigh", "max"], "preserves opus effort levels")
        expect(models[2].id == "haiku" && models[2].efforts == ["low", "medium"], "preserves haiku effort levels")

        let defaults = UserDefaults(suiteName: "violet.test.claude.\(UUID().uuidString)")!
        let choices = ModelChoices(defaults: defaults)
        choices.claudeSignedIn(ChatGPTAccount(email: "alice@example.com", workspace: nil), client: "claude-code 2.1.351")
        choices.fetchClaudeModels = { done in
            done(FetchedModels(
                account: ChatGPTAccount(email: "alice@example.com", workspace: nil),
                client: "claude-code 2.1.351",
                models: models
            ))
            return {}
        }
        choices.refreshClaudeModels(.person)
        expect(choices.claudeCatalog?.models.count == 3, "populates Claude catalog")
        choices.choose(.claude, model: "opus", path: .typedChat)
        choices.choose(.claude, effort: "xhigh", path: .typedChat)
        expect(choices.route(.typedChat, provider: .claude) == ModelRoute(model: "opus", effort: "xhigh"), "persists Claude route")
        expect(choices.route(.typedChat, provider: .codex) == ModelDecision.unpicked(.typedChat, provider: .codex), "does not clobber ChatGPT route")
        expect(choices.route(.typedChat, provider: .antigravity) == ModelDecision.unpicked(.typedChat, provider: .antigravity), "does not clobber Antigravity route")

        let signedOutDecision = choices.decision(.claude) { $0.signedIn = false }
        expect(signedOutDecision.refusal?.contains("Claude Code") == true, "refuses when signed out")
    }

    private static func testCrossAccountBoundaryIsolation() {
        var clock = Date(timeIntervalSince1970: 1_700_000_000)
        let defaults = UserDefaults(suiteName: "violet.test.claude.boundary.\(UUID().uuidString)")!
        let choices = ModelChoices(defaults: defaults, now: { clock })

        let alice = ChatGPTAccount(email: "alice@example.com", workspace: nil)
        let bob = ChatGPTAccount(email: "bob@example.com", workspace: nil)
        choices.claudeSignedIn(alice, client: "claude-code 2.1.351")
        let aliceTime = clock
        expect(!choices.claudeAccountChanged, "initial Claude account has no boundary violation")
        expect(choices.mayShare(aliceTime, provider: .claude), "Alice's words may be shared with Alice")

        clock = clock.addingTimeInterval(60)
        choices.claudeSignedIn(bob, client: "claude-code 2.1.351")
        expect(choices.claudeAccountChanged, "switching Claude account trips boundary")
        expect(!choices.accountChanged && !choices.antigravityAccountChanged, "other cloud boundaries stay independent")

        let blocked = choices.decision(.claude) { $0.signedIn = true }
        expect(!blocked.canSend && blocked.needsNewChat, "blocks sending across Claude account switch until New Chat")
        expect(blocked.refusal?.contains("Claude Code") == true, "refusal names Claude Code")
        expect(!choices.mayShare(aliceTime, provider: .claude), "Alice's words never leak to Bob")

        clock = clock.addingTimeInterval(10)
        choices.newChat()
        expect(!choices.claudeAccountChanged, "newChat clears Claude accountChanged")
        expect(!choices.mayShare(aliceTime, provider: .claude), "words before boundary stay unshareable")
        expect(choices.mayShare(clock.addingTimeInterval(5), provider: .claude), "words after boundary may be shared with Bob")

        // Pre-Claude `violet.models.v2` record decodes cleanly
        let legacySuite = "violet.test.claude.legacy.\(UUID().uuidString)"
        let legacyDefaults = UserDefaults(suiteName: legacySuite)!
        defer { legacyDefaults.removePersistentDomain(forName: legacySuite) }
        let codexAccount = ChatGPTAccount(email: "codex@example.com", workspace: nil)
        let legacyJSON = """
        {"picks":{"\(codexAccount.key)":{"model":"gpt-6.2-sol","effort":"medium"}},"rejected":{},"broRejected":[],"account":{"person":"\(codexAccount.person)"},"chatAccount":{"person":"\(codexAccount.person)"},"boundary":false,"legacyAdopted":true}
        """
        legacyDefaults.set(Data(legacyJSON.utf8), forKey: "violet.models.v2")
        let upgraded = ModelChoices(defaults: legacyDefaults, now: { clock }, after: { _, _ in })
        expect(upgraded.account == codexAccount && upgraded.claudeAccount == nil, "legacy record upgrades cleanly with nil Claude account")
    }

    private static func testHandsetPickerAndBuilderChoice() {
        let options: [HandsetModelPickerPolicy.Option] = [
            .init(id: "local", label: "Violet", available: true, reason: ""),
            .init(id: "bro", label: "Bro", available: false, reason: "Set up Bro"),
            .init(id: "codex", label: "ChatGPT", available: false, reason: "Sign in to ChatGPT"),
            .init(id: "claude", label: "Claude", available: true, reason: ""),
            .init(id: "antigravity", label: "Antigravity", available: false, reason: "Sign in to Google Antigravity"),
        ]
        let reqID = String(repeating: "b", count: 32)
        let err = HandsetModelPickerPolicy.validate(
            id: "claude",
            revision: "rev-1",
            requestID: reqID,
            currentRevision: "rev-1",
            options: options,
            busy: false,
            identityBound: true
        )
        expect(err == nil, "allows selecting available claude option")

        expect(
            CloudProviderDefault.effective(preferred: nil, codexSignedIn: false, antigravitySignedIn: false, claudeSignedIn: true) == .claude,
            "auto-selects Claude Code when only Claude is signed in"
        )
        expect(
            CloudProviderDefault.effective(preferred: .claude, codexSignedIn: true, antigravitySignedIn: true, claudeSignedIn: true) == .claude,
            "honors Claude Code default when all three cloud accounts are signed in"
        )
        expect(
            AppBuilderChoice.select(codexSignedIn: false, antigravitySignedIn: false, claudeSignedIn: true, defaultCloud: .codex, preferLocal: false) == .claude,
            "routes builds to Claude Code when only Claude is signed in"
        )
        expect(
            AppBuilderChoice.select(codexSignedIn: true, antigravitySignedIn: true, claudeSignedIn: true, defaultCloud: .claude, preferLocal: true) == .local,
            "honors local preference over Claude Code"
        )
    }

    private static func testAccountGenerationAndBuilderLifetime() {
        var gens = CloudAccountGenerations()
        for provider in [CloudProviderDefault.codex, .claude, .antigravity] {
            let builderChoice: AppBuilderChoice = provider == .codex ? .codex : (provider == .claude ? .claude : .antigravity)
            let initialChange = gens.update(provider: provider, signedIn: true, accountKey: "alice@example.com")
            expect(!initialChange, "initial sign-in for \(provider) establishes generation 0 without spurious retirement")
            let lease = BuilderSessionReusePolicy(provider: builderChoice, architecture: "aarch64", accountGeneration: gens.generation(for: provider))
            expect(
                lease.canReuse(requestedChoice: builderChoice, requestedArchitecture: "aarch64", currentGeneration: gens.generation(for: provider), hasLiveThread: true, isSignedIn: true),
                "reuses cached builder on same account generation for \(provider)"
            )
            expect(
                !lease.canReuse(requestedChoice: builderChoice, requestedArchitecture: "armv7", currentGeneration: gens.generation(for: provider), hasLiveThread: true, isSignedIn: true),
                "does not reuse builder across target architecture change"
            )

            // Same account re-reported keeps generation stable.
            expect(!gens.update(provider: provider, signedIn: true, accountKey: "alice@example.com"), "same account keeps generation")

            // Switching accounts advances generation and invalidates cached builder.
            expect(gens.update(provider: provider, signedIn: true, accountKey: "bob@example.com"), "account switch advances generation for \(provider)")
            expect(
                !lease.canReuse(requestedChoice: builderChoice, requestedArchitecture: "aarch64", currentGeneration: gens.generation(for: provider), hasLiveThread: true, isSignedIn: true),
                "refuses cached builder reuse after account switch for \(provider)"
            )
            expect(
                lease.shouldRetireAfterBuild(currentGeneration: gens.generation(for: provider), forced: false),
                "retires builder immediately after in-flight build when generation advanced"
            )

            // Explicit sign-out invalidates generation even before another account signs in.
            let bobLease = BuilderSessionReusePolicy(provider: builderChoice, architecture: "aarch64", accountGeneration: gens.generation(for: provider))
            gens.invalidate(provider)
            expect(
                !bobLease.canReuse(requestedChoice: builderChoice, requestedArchitecture: "aarch64", currentGeneration: gens.generation(for: provider), hasLiveThread: true, isSignedIn: true),
                "sign-out invalidates cached builder generation for \(provider)"
            )
        }
    }

    private static func testWorkspaceAndToolConfinement() {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("violet-claude-sandbox-\(UUID().uuidString)")
        let supportParent = root.appendingPathComponent("support")
        let workspace = supportParent.appendingPathComponent("phone-a/workspace")
        let siblingWorkspace = supportParent.appendingPathComponent("phone-b/workspace")
        let osRoot = root.appendingPathComponent("os-repo")
        let nestedDenied = osRoot.appendingPathComponent("build/agent-workspace")
        let outsideFile = root.appendingPathComponent("outside.txt")
        try? fm.createDirectory(at: workspace, withIntermediateDirectories: true)
        try? fm.createDirectory(at: siblingWorkspace, withIntermediateDirectories: true)
        try? fm.createDirectory(at: nestedDenied, withIntermediateDirectories: true)
        try? Data("secret".utf8).write(to: outsideFile)
        try? Data("ok".utf8).write(to: workspace.appendingPathComponent("app.py"))
        let symlinkEscape = workspace.appendingPathComponent("escape-link")
        try? fm.createSymbolicLink(at: symlinkEscape, withDestinationURL: outsideFile)
        defer { try? fm.removeItem(at: root) }

        let mcpTools: Set<String> = ["find_apps", "emulator_screenshot"]

        // Default-deny confinement works even with EMPTY deniedDirectories (no denylist required).
        expect(
            !CloudPathSandbox.isPathAuthorized("/etc/passwd", workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "denies absolute path outside workspace even when deniedDirectories is empty"
        )
        expect(
            !CloudPathSandbox.isPathAuthorized("~/.ssh/id_rsa", workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "denies tilde path outside workspace even when deniedDirectories is empty"
        )
        expect(
            !CloudPathSandbox.isPathAuthorized("../outside.txt", workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "denies relative parent traversal outside workspace"
        )
        expect(
            !CloudPathSandbox.isPathAuthorized("escape-link", workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "denies symlink inside workspace pointing outside authorized roots"
        )
        expect(
            CloudPathSandbox.isPathAuthorized("app.py", workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "allows relative file inside workspace"
        )

        // Narrower workspace carve-out inside broader denied parent, plus narrower denied subtree inside OS root.
        let denied = [supportParent, nestedDenied]
        expect(
            CloudPathSandbox.isPathAuthorized(workspace.appendingPathComponent("app.py").path, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "allows authorized workspace carved out of denied parent"
        )
        expect(
            !CloudPathSandbox.isPathAuthorized(siblingWorkspace.appendingPathComponent("secret.py").path, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "denies sibling phone workspace under denied parent"
        )
        expect(
            CloudPathSandbox.isPathAuthorized(osRoot.appendingPathComponent("apps/open/home/src/main.rs").path, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "allows additionalWriteRoots"
        )
        expect(
            !CloudPathSandbox.isPathAuthorized(nestedDenied.appendingPathComponent("token").path, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "denies narrower denied directory inside additionalWriteRoots"
        )

        // Default-deny tool authorization across all four modes.
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "mcp__violet__find_apps", input: [:], mode: .appAnswerer, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "appAnswerer denies even registered Violet MCP tools"
        )
        expect(
            CloudPathSandbox.authorizeClaudeTool(name: "mcp__violet__find_apps", input: [:], mode: .readOnly, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "readOnly allows registered Violet MCP tools"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "mcp__violet__unregistered", input: [:], mode: .readOnly, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "denies unregistered Violet MCP tools"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Read", input: ["file_path": workspace.appendingPathComponent("app.py").path], mode: .readOnly, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [], deniedDirectories: []),
            "readOnly denies built-in file tools"
        )
        expect(
            CloudPathSandbox.authorizeClaudeTool(name: "Edit", input: ["file_path": workspace.appendingPathComponent("app.py").path], mode: .macChatWorkspace, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "macChatWorkspace allows scoped file edits inside authorized workspace"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Read", input: ["file_path": "/etc/passwd"], mode: .macChatWorkspace, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "macChatWorkspace denies reading outside authorized roots"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Bash", input: ["command": "ls"], mode: .macChatWorkspace, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "macChatWorkspace denies Bash by default"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "WebFetch", input: ["url": "https://example.com"], mode: .builder, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "builder denies unsupported built-in tools like WebFetch by default"
        )
        expect(
            CloudPathSandbox.authorizeClaudeTool(name: "Bash", input: ["command": "./build python/tally"], mode: .builder, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "builder allows sandboxed workspace Bash command"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Bash", input: ["command": "./build", "dangerouslyDisableSandbox": true], mode: .builder, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "builder denies dangerouslyDisableSandbox"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Bash", input: ["command": "cat /etc/passwd"], mode: .builder, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "builder denies Bash referencing path outside authorized roots"
        )
        expect(
            !CloudPathSandbox.authorizeClaudeTool(name: "Bash", input: ["command": "cat escape-link"], mode: .builder, registeredMCPTools: mcpTools, workspace: workspace, additionalWriteRoots: [osRoot], deniedDirectories: denied),
            "builder denies Bash referencing workspace symlink escaping authorized roots"
        )

        // CLI launch argument confinement invariants (never pass bearer credentials, always enforce manual host gate + sandbox).
        let chatRO = ClaudeCode("chat", workspace: workspace, instructions: "", tools: [], sandbox: "read-only", effort: "low")
        let roArgs = chatRO.launchArguments()
        expect(!roArgs.contains(where: { $0.localizedCaseInsensitiveContains("bearer") || $0.localizedCaseInsensitiveContains("authorization") }), "read-only args contain no bearer token")
        expect(roArgs.contains("--permission-mode") && roArgs.contains("manual") && !roArgs.contains("acceptEdits"), "read-only uses manual permission mode")

        let chatWS = ClaudeCode("chat", workspace: workspace, instructions: "", tools: [], sandbox: "workspace-write", effort: "low")
        let wsArgs = chatWS.launchArguments()
        expect(wsArgs.contains("Read,Edit,Write,Glob,Grep") && !wsArgs.contains("Read,Edit,Write,Glob,Grep,Bash"), "Mac chat workspace mode excludes Bash")
        expect(wsArgs.contains("--settings") && wsArgs.contains("manual"), "Mac chat workspace mode enables sandbox settings and manual host gate")

        let builder = ClaudeCode("builder", workspace: workspace, instructions: "", tools: [], sandbox: "workspace-write", effort: "high")
        let builderArgs = builder.launchArguments()
        expect(builderArgs.contains("Read,Edit,Write,Glob,Grep,Bash") && builderArgs.contains("--settings") && builderArgs.contains("manual"), "builder uses scoped tools, sandbox settings, and manual host gate")

        let appAns = ClaudeCode("apps", workspace: workspace, instructions: "", tools: [], sandbox: "read-only", effort: "low")
        let appArgs = appAns.launchArguments(forAppQuestion: true)
        expect(appArgs.contains("--permission-prompts") && appArgs.contains("none") && appArgs.contains("--tools"), "app answerer disables tools and permission prompts")
    }

    private static func testMCPPrivateTransportAndCredentialRetirement() {
        let tools: [[String: Any]] = [[
            "type": "function",
            "name": "ping",
            "description": "Ping",
            "inputSchema": ["type": "object", "properties": [String: Any]()],
        ]]
        let server = LoopbackMCPServer(tools: tools) { _, _, done in
            done(["success": true, "contentItems": [["type": "inputText", "text": "pong"]]])
        }
        var started = false
        server.start { ok in started = ok }
        let startDeadline = Date().addingTimeInterval(5)
        while !started && Date() < startDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        expect(started && server.port > 0, "loopback MCP server started")
        guard let cfg = server.claudeServersConfig?["violet"] as? [String: Any],
              let urlStr = cfg["url"] as? String,
              let headers = cfg["headers"] as? [String: String],
              let authHeader = headers["Authorization"],
              let url = URL(string: urlStr) else {
            expect(false, "claudeServersConfig produced valid private config")
            return
        }

        func postToolsList(auth: String) -> Int {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(auth, forHTTPHeaderField: "Authorization")
            req.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#.utf8)
            var status = 0
            let sem = DispatchSemaphore(value: 0)
            URLSession.shared.dataTask(with: req) { _, resp, _ in
                status = (resp as? HTTPURLResponse)?.statusCode ?? -1
                sem.signal()
            }.resume()
            _ = sem.wait(timeout: .now() + 5)
            return status
        }

        expect(postToolsList(auth: "Bearer wrong") == 401, "rejects wrong bearer token")
        expect(postToolsList(auth: authHeader) == 200, "accepts active session bearer token")

        // Retiring the token immediately invalidates the old credential even before socket teardown completes.
        server.retireToken()
        expect(server.claudeServersConfig == nil && server.acpConfig == nil, "retired token yields no MCP config")
        expect(postToolsList(auth: authHeader) == 401, "retired bearer token is immediately rejected with 401")
        server.stop()
    }

    private static func testCrossAppQuestionIsolationAndCancelRetirement() {
        let fakePath = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("voice/violet_voice/tests/fake_claude_cli.py")
        try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakePath.path)
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("violet-claude-apps-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let cc = ClaudeCode("apps", workspace: tmp, instructions: "Answer one app question.", tools: [], sandbox: "read-only", effort: "low")
        var readyErr: String? = "pending"
        cc.start(login: ClaudeCodeLogin(binary: fakePath.path), account: { _ in }, ready: { err in readyErr = err })
        let readyDeadline = Date().addingTimeInterval(5)
        while readyErr == "pending" && Date() < readyDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        expect(readyErr == nil, "app answerer started cleanly: \(readyErr ?? "")")

        // Two sequential questions from different apps must run in distinct fresh processes (different PIDs, TURNS:1 each).
        var reply1: String?
        _ = cc.ask([["type": "text", "text": "TRIGGER_PID appA"]], schema: nil) { text, err in
            expect(err == nil, "question 1 succeeded: \(err ?? "")")
            reply1 = text
        }
        let d1 = Date().addingTimeInterval(10)
        while reply1 == nil && Date() < d1 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }

        var reply2: String?
        _ = cc.ask([["type": "text", "text": "TRIGGER_PID appB"]], schema: nil) { text, err in
            expect(err == nil, "question 2 succeeded: \(err ?? "")")
            reply2 = text
        }
        let d2 = Date().addingTimeInterval(10)
        while reply2 == nil && Date() < d2 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }

        let pid1 = reply1?.split(separator: " ").first.map(String.init)
        let pid2 = reply2?.split(separator: " ").first.map(String.init)
        expect(pid1 != nil && pid2 != nil && pid1 != pid2, "each phone app question uses a fresh isolated process (\(reply1 ?? "") vs \(reply2 ?? ""))")
        expect(reply1?.contains("TURNS:1") == true && reply2?.contains("TURNS:1") == true, "no conversation history reused across app questions")

        // Cancelling slow question A and immediately asking question B must never leak A's callback or result to B.
        let marker = tmp.appendingPathComponent("slow-started.txt")
        setenv("FAKE_CLAUDE_SLOW_MARKER", marker.path, 1)
        defer { unsetenv("FAKE_CLAUDE_SLOW_MARKER") }
        var cancelledCalled = false
        let cancelSlow = cc.ask([["type": "text", "text": "TRIGGER_SLOW_REPLY"]], schema: nil) { _, _ in
            cancelledCalled = true
        }
        let mDeadline = Date().addingTimeInterval(5)
        while !FileManager.default.fileExists(atPath: marker.path) && Date() < mDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        expect(FileManager.default.fileExists(atPath: marker.path), "slow request spawned before cancellation")
        cancelSlow()

        var replyB: String?
        _ = cc.ask([["type": "text", "text": "TRIGGER_PID afterCancel"]], schema: nil) { text, err in
            expect(err == nil, "question after cancel succeeded: \(err ?? "")")
            replyB = text
        }
        let d3 = Date().addingTimeInterval(10)
        while replyB == nil && Date() < d3 { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        RunLoop.main.run(until: Date().addingTimeInterval(0.7))
        cc.stop()
        expect(!cancelledCalled, "cancelled app question callback is never invoked")
        expect(replyB?.contains("afterCancel") == true && replyB?.contains("LATE_CANCELLED_REPLY") == false, "subsequent app question never receives cancelled question's late result: \(replyB ?? "")")
    }

    private static func testLiveStreamJSONAgainstFakeServer() {
        let fakePath = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("voice/violet_voice/tests/fake_claude_cli.py")
        try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakePath.path)
        guard FileManager.default.isExecutableFile(atPath: fakePath.path) else {
            fputs("FAIL: fake_claude_cli.py not executable at \(fakePath.path)\n", stderr)
            exit(1)
        }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("violet-claude-swift-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let tools: [[String: Any]] = [[
            "type": "function",
            "name": "find_apps",
            "description": "Search VioletOS apps",
            "inputSchema": ["type": "object", "properties": ["query": ["type": "string"]], "required": ["query"]],
        ]]
        let cc = ClaudeCode("chat", workspace: tmp, instructions: "Be brief.", tools: tools, sandbox: "read-only", effort: "low")
        cc.use(model: "sonnet")

        var started = false
        var toolCalled = false
        var replyText = ""
        var argvReply = ""
        var phase = 0
        var turnOk: Bool? = nil

        cc.onTool = { name, args, done in
            expect(name == "find_apps", "received expected tool name")
            expect(args["query"] as? String == "chess", "received expected tool args")
            toolCalled = true
            done(["success": true, "contentItems": [["type": "inputText", "text": "{\"apps\":[\"chess\"]}"]]])
        }
        cc.onMessage = { _, text in
            if phase == 0 { replyText = text } else { argvReply = text }
        }
        cc.onTurnEnd = { ok in
            if phase == 0 && ok {
                phase = 1
                cc.say("TRIGGER_ARGV_CHECK")
            } else {
                turnOk = ok
            }
        }

        cc.start(login: ClaudeCodeLogin(binary: fakePath.path), account: { signedIn in
            expect(signedIn, "fake claude reports signed in")
        }, ready: { err in
            expect(err == nil, "stream-json start succeeded: \(err ?? "")")
            started = true
            expect(cc.accountEmail == "tester@example.com", "captured account email")
            expect(cc.available.count == 3, "normalized 3 concrete models from fake claude")
            cc.say("TRIGGER_TOOL")
        })

        let deadline = Date().addingTimeInterval(15)
        while turnOk == nil && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        cc.stop()
        expect(started, "ClaudeCode stream-json started")
        expect(toolCalled, "Loopback HTTP MCP tool round-trip succeeded via private mcp_set_servers")
        expect(turnOk == true, "turns completed cleanly")
        expect(replyText.contains("TOOL:{\"apps\":[\"chess\"]}"), "received MCP tool output in reply: \(replyText)")
        expect(argvReply == "ARGV_CLEAN:true", "Claude CLI process arguments never contain MCP bearer credentials: \(argvReply)")
    }

    private static func testRPCTimeoutAndCleanup() {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("violet-claude-timeout-\(UUID().uuidString)")
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let hangScript = root.appendingPathComponent("hang-claude.py")
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        if sys.argv[1:3] == ["auth", "status"]:
            print(json.dumps({"loggedIn": True, "email": "timeout@example.com", "authMethod": "claude.ai"}))
            sys.exit(0)
        for line in sys.stdin:
            msg = json.loads(line)
            if msg.get("type") == "control_request" and (msg.get("request") or {}).get("subtype") == "initialize":
                print(json.dumps({"type":"control_response","response":{"subtype":"success","request_id":msg["request_id"],"response":{"claude_code_version":"2.1","models":[]}}}), flush=True)
            elif msg.get("type") == "user":
                time.sleep(30)
        """
        try! Data(script.utf8).write(to: hangScript)
        try! fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: hangScript.path)

        let cc = ClaudeCode("chat", workspace: root, instructions: "", tools: [], sandbox: "read-only", effort: nil)
        cc.rpcTimeout = 5
        cc.promptTimeout = 0.4
        var turnResult: Bool? = nil
        cc.onTurnEnd = { ok in turnResult = ok }
        cc.start(login: ClaudeCodeLogin(binary: hangScript.path), account: { _ in }, ready: { err in
            expect(err == nil, "hang server starts cleanly: \(err ?? "")")
            cc.say("hang forever")
        })
        let deadline = Date().addingTimeInterval(6)
        while turnResult == nil && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        expect(turnResult == false, "hung prompt fails cleanly on timeout")
        expect(cc.activeTurn == nil, "activeTurn clears after timeout")
        ClaudeCode.stopAll()
    }
}
