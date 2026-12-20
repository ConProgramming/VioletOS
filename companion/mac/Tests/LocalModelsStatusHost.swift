// Compile alongside VioletAgent/LocalModelsStatus.swift and run the resulting host executable.
import Foundation

@main
enum LocalModelsStatusHost {
    static func main() throws {
        try testFullLocalStackRunning()
        try testVoiceDownloadAndStartupStages()
        try testBroModeAndConditionalVisibility()
        try testShieldAndLocomoAndDictationMappings()
        try testModelActionsAndInklingInstaller()
        try testDiskProbes()
        try testHostMergeAndSummary()
        try testPurposeGrouping()
        print("LocalModelsStatus inventory, probes and state mappings passed")
    }

    private static func entry(_ id: String, in entries: [LocalModelEntry]) -> LocalModelEntry {
        guard let found = entries.first(where: { $0.id == id }) else {
            fatalError("Missing model entry \(id); got \(entries.map(\.id))")
        }
        return found
    }

    private static func testFullLocalStackRunning() throws {
        var input = LocalModelsInput()
        input.inkling = InklingRuntimeSnapshot(
            port: 8080,
            starting: false,
            ready: true,
            attachedExternal: false,
            servedModels: ["flint"],
            configuredModelID: "flint",
            checkpointLabel: "inkling-2-mini-q4",
            checkpointInstalled: true,
            runtimeInstalled: true,
            hasDraft: true,
            contextLength: 32768,
            loopPasses: 3
        )
        input.speech = VoiceSpeechRuntimeSnapshot(
            environmentInstalled: true,
            modelsDownloaded: true,
            speechEnabled: true,
            voiceReady: true,
            daemonRunning: true,
            workerRunning: true,
            online: true,
            activity: "speaking",
            hearingSpeech: false,
            activeVoice: "zoey",
            ttsRepo: "gradium/phonon-31m-en",
            loadSeconds: ["listener": 2.4, "speaker": 1.1, "inkling": 0.2]
        )
        input.builder = LocalBuilderRuntimeSnapshot(
            workerRunning: true,
            ready: true,
            building: true,
            choice: .local,
            port: 8080,
            modelID: "flint",
            progressDetail: "Compiling Python app",
            nanoReady: true
        )
        input.appModel = AppModelRuntimeSnapshot(
            enabled: true,
            backend: .localChat(port: 8080),
            activeApp: "meals",
            queuedCount: 2,
            modelLabel: "Inkling (local)"
        )
        input.shield = ShieldTelemetrySnapshot(
            modelState: "EmbeddingGemma 2 (270M, int8) + hybrid head",
            computeUnits: "CPU+GPU",
            linkUp: true,
            windowsScored: 14,
            lastLatencyMs: 36.4,
            shieldsSent: 1
        )
        input.locomo = LocomoRuntimeSnapshot(
            appInstalled: true,
            appRunning: true,
            generating: true,
            queuedJobs: 1,
            activeStation: "Cool Jazz",
            statusMessage: "Locomo is making Cool Jazz music…",
            repository: "Serveurperso/ACE-Step-1.5-GGUF",
            files: [
                LocomoManifestFile(fileName: "acestep-5Hz-lm-4B-Q8_0.gguf", role: "language-planner", quantization: "Q8_0", bytes: 4_457_323_648),
                LocomoManifestFile(fileName: "acestep-v15-xl-turbo-Q8_0.gguf", role: "xl-turbo-dit", quantization: "Q8_0", bytes: 5_305_828_736),
            ],
            setupReady: true
        )
        input.dictation = DictationRuntimeSnapshot(active: true, authorized: true, available: true, supportsOnDevice: true)

        let models = LocalModelInventory.build(input)
        // Bro is not selected and has no pair token, so it should not clutter the list.
        precondition(!models.contains(where: { $0.id == "bro-voice" }))

        let inkling = entry("inkling-llm", in: models)
        precondition(inkling.state == .running && inkling.isLoaded)
        precondition(inkling.name == "Inkling 2 Mini + DFlash2")
        precondition(inkling.identifier == "inkling-2-mini-q4 (flint)")
        precondition(inkling.activeTask == "Compiling Python app")
        precondition(inkling.detail?.contains("127.0.0.1:8080") == true)
        precondition(inkling.submodels.count == 2)

        let vad = entry("voice-vad", in: models)
        precondition(vad.state == .ready && vad.isLoaded && vad.identifier == "mlx-community/silero-vad")
        input.speech.hearingSpeech = true
        let detecting = entry("voice-vad", in: LocalModelInventory.build(input))
        precondition(detecting.state == .running && detecting.activeTask == "Speech detected")

        let streamASR = entry("voice-asr-stream", in: models)
        precondition(streamASR.state == .ready && streamASR.isLoaded && streamASR.identifier == "mlx-community/nemotron-3.5-asr-streaming-0.6b")

        let finalASR = entry("voice-asr-final", in: models)
        precondition(finalASR.state == .ready && finalASR.isLoaded && finalASR.identifier == "mlx-community/parakeet-tdt-0.6b-v3")

        let turn = entry("voice-turn", in: models)
        precondition(turn.state == .ready && turn.isLoaded && turn.identifier == "mlx-community/smart-turn-v3")

        let tts = entry("voice-tts", in: models)
        precondition(tts.state == .running && tts.isLoaded && tts.activeTask == "Speaking (zoey)")
        precondition(tts.identifier == "gradium/phonon-31m-en")

        let builder = entry("local-builder", in: models)
        precondition(builder.state == .running && builder.isLoaded && builder.activeTask == "Compiling Python app")

        let appLLM = entry("phone-app-llm", in: models)
        precondition(appLLM.state == .running && appLLM.isLoaded && appLLM.activeTask == "Answering meals")
        precondition(appLLM.detail == "1 queued")

        let shield = entry("violet-shield", in: models)
        precondition(shield.state == .running && shield.isLoaded && shield.backend == "CoreML · CPU+GPU")
        precondition(shield.detail?.contains("14 windows") == true && shield.detail?.contains("36 ms") == true)
        precondition(shield.detail?.contains("1 warning") == true)

        let locomo = entry("locomo-music", in: models)
        precondition(locomo.state == .running && locomo.isLoaded && locomo.activeTask == "Generating Cool Jazz")
        precondition(locomo.identifier == "Serveurperso/ACE-Step-1.5-GGUF")
        precondition(locomo.submodels.count == 2)

        let dictation = entry("handset-dictation", in: models)
        precondition(dictation.state == .running && dictation.isLoaded && dictation.activeTask == "Dictating")

        // When user starts talking, ASR + Smart-Turn flip to running.
        input.speech.hearingSpeech = true
        let hearingModels = LocalModelInventory.build(input)
        precondition(entry("voice-asr-stream", in: hearingModels).state == .running)
        precondition(entry("voice-asr-final", in: hearingModels).state == .running)
        precondition(entry("voice-turn", in: hearingModels).state == .running)
    }

    private static func testVoiceDownloadAndStartupStages() throws {
        precondition(LocalModelInventory.downloadTargetID(for: "Downloading speech detection") == "voice-vad")
        precondition(LocalModelInventory.downloadTargetID(for: "Downloading conversation timing") == "voice-turn")
        precondition(LocalModelInventory.downloadTargetID(for: "Downloading speech recognition") == "voice-asr-stream")
        precondition(LocalModelInventory.downloadTargetID(for: "Downloading transcription") == "voice-asr-final")
        precondition(LocalModelInventory.downloadTargetID(for: "Downloading voices") == "voice-tts")

        var input = LocalModelsInput()
        input.speech.downloading = true
        input.speech.downloadTitle = "Downloading transcription"
        input.speech.downloadBytes = 250_000_000
        input.speech.downloadTotalBytes = 600_000_000
        let downloading = LocalModelInventory.build(input)
        precondition(entry("voice-asr-final", in: downloading).state == .downloading)
        precondition(entry("voice-asr-final", in: downloading).detail?.contains("of") == true)
        precondition(entry("voice-tts", in: downloading).state == .off)
        let summary = LocalModelsSummary(entries: downloading)
        precondition(summary.downloadingCount == 1 && summary.shortLabel == "1 local model downloading")

        // Startup stage: loading voice means listener models are already loaded (.ready) and TTS is .starting.
        input.speech.downloading = false
        input.speech.modelsDownloaded = true
        input.speech.voiceStarting = true
        input.speech.startupDetail = "Loading voice (zoey)"
        let starting = LocalModelInventory.build(input)
        precondition(entry("voice-vad", in: starting).state == .ready && entry("voice-vad", in: starting).isLoaded)
        precondition(entry("voice-asr-final", in: starting).state == .ready && entry("voice-asr-final", in: starting).isLoaded)
        precondition(entry("voice-tts", in: starting).state == .starting && !entry("voice-tts", in: starting).isLoaded)

        // Paused inference (--no-inference)
        input.speech.voiceStarting = false
        input.speech.speechEnabled = false
        input.inkling.checkpointInstalled = true
        let paused = LocalModelInventory.build(input)
        precondition(entry("inkling-llm", in: paused).state == .paused)
        precondition(entry("voice-tts", in: paused).state == .paused)
    }

    private static func testBroModeAndConditionalVisibility() throws {
        var input = LocalModelsInput()
        input.voiceBackendIsBro = true
        input.bro = BroRuntimeSnapshot(
            selected: true,
            hasPairToken: true,
            endpoint: "wss://127.0.0.1:9443/violet/voice",
            connecting: false,
            connected: true,
            ready: true,
            muted: false,
            speaking: true,
            modelLabel: "gpt-realtime",
            activity: "speaking"
        )
        let running = LocalModelInventory.build(input)
        precondition(running.first?.id == "bro-voice")
        let bro = entry("bro-voice", in: running)
        precondition(bro.state == .running && bro.isLoaded && bro.identifier == "gpt-realtime" && bro.activeTask == "Speaking")
        precondition(entry("voice-vad", in: running).state == .off)

        // Muted Bro session
        input.bro.muted = true
        input.bro.speaking = false
        let muted = LocalModelInventory.build(input)
        precondition(entry("bro-voice", in: muted).state == .paused && entry("bro-voice", in: muted).activeTask == "Muted")

        // Standby Bro
        input.bro.connected = false
        input.bro.muted = false
        let standby = LocalModelInventory.build(input)
        precondition(entry("bro-voice", in: standby).state == .ready && !entry("bro-voice", in: standby).isLoaded)

        // Bro NOT selected, but pair-token exists -> shown as off
        input.voiceBackendIsBro = false
        input.bro.selected = false
        let standbyHidden = LocalModelInventory.build(input)
        precondition(entry("bro-voice", in: standbyHidden).state == .off)

        // Stale voiceBackendIsBro == true when hasPairToken == false -> bro-voice hidden and local models NOT marked "Bro selected"
        var staleBro = LocalModelsInput()
        staleBro.voiceBackendIsBro = true
        staleBro.bro = BroRuntimeSnapshot(
            selected: true,
            hasPairToken: false,
            endpoint: "wss://127.0.0.1:9443/violet/voice",
            connecting: false,
            connected: false,
            ready: false
        )
        staleBro.inkling.checkpointInstalled = true
        staleBro.inkling.runtimeInstalled = true
        staleBro.speech.modelsDownloaded = true
        staleBro.speech.speechEnabled = true
        staleBro.speech.modelSetupEnabled = true
        let staleStopped = LocalModelInventory.build(staleBro)
        precondition(!staleStopped.contains(where: { $0.id == "bro-voice" }))
        let staleInkling = entry("inkling-llm", in: staleStopped)
        precondition(staleInkling.detail == "Installed · not started")
        precondition(staleInkling.detail?.localizedCaseInsensitiveContains("bro") == false)
        precondition(staleInkling.action == .retryInkling)
        let staleVad = entry("voice-vad", in: staleStopped)
        precondition(staleVad.detail == "Downloaded · not running")
        precondition(staleVad.detail?.localizedCaseInsensitiveContains("bro") == false)
        precondition(staleVad.action == .startVoiceModels)
        let staleTts = entry("voice-tts", in: staleStopped)
        precondition(staleTts.detail == "Downloaded · not running")
        precondition(staleTts.detail?.localizedCaseInsensitiveContains("bro") == false)
        precondition(staleTts.action == .startVoiceModels)

        staleBro.inkling.ready = true
        staleBro.speech.voiceReady = true
        staleBro.speech.activity = "speaking"
        let staleRunning = LocalModelInventory.build(staleBro)
        precondition(!staleRunning.contains(where: { $0.id == "bro-voice" }))
        precondition(entry("inkling-llm", in: staleRunning).state == .running)
        precondition(entry("voice-tts", in: staleRunning).state == .running)
        precondition(entry("voice-tts", in: staleRunning).activeTask == "Speaking (zoey)")
    }

    private static func testShieldAndLocomoAndDictationMappings() throws {
        var input = LocalModelsInput()
        input.shield = ShieldTelemetrySnapshot(modelState: "model unavailable: missing bundle (Tier 0 only)", linkUp: true)
        input.locomo = LocomoRuntimeSnapshot(appInstalled: false, setupPhase: "failed", setupMessage: "Out of disk space")
        input.dictation = DictationRuntimeSnapshot(active: false, authorized: true, available: true, supportsOnDevice: true)
        input.appModel = AppModelRuntimeSnapshot(enabled: false, backend: .codex)
        input.builder = LocalBuilderRuntimeSnapshot(choice: .select(signedIn: true, preferLocal: false))

        let entries = LocalModelInventory.build(input)
        precondition(entry("violet-shield", in: entries).state == .unavailable)
        precondition(entry("violet-shield", in: entries).activeTask == "Tier 0 rules active")
        precondition(entry("locomo-music", in: entries).state == .unavailable)
        precondition(entry("handset-dictation", in: entries).state == .ready)
        precondition(entry("phone-app-llm", in: entries).state == .paused)
        precondition(entry("local-builder", in: entries).state == .off)
        precondition(AppBuilderChoice.select(signedIn: false, preferLocal: false) == .local)
        input.builder.choice = .select(signedIn: true, preferLocal: true)
        input.builder.nanoUnavailable = true
        precondition(entry("local-builder", in: LocalModelInventory.build(input)).action == .installInkling)
        input.builder.nanoUnavailable = false
        input.inkling.checkpointInstalled = true
        input.inkling.runtimeInstalled = true
        let local = entry("local-builder", in: LocalModelInventory.build(input))
        precondition(local.state == .ready && !local.isLoaded)
        input.builder.workerRunning = true
        input.builder.ready = true
        input.builder.choice = .select(signedIn: true, preferLocal: false)
        precondition(entry("local-builder", in: LocalModelInventory.build(input)).state == .off)
    }

    private static func testModelActionsAndInklingInstaller() throws {
        // 1. Missing voice models + missing Inkling + missing Locomo -> Install actions
        var missing = LocalModelsInput()
        missing.speech.modelsDownloaded = false
        missing.speech.modelSetupEnabled = true
        missing.speech.speechEnabled = true
        missing.inkling.checkpointInstalled = false
        missing.inkling.runtimeInstalled = false
        missing.locomo.appInstalled = false
        let missingEntries = LocalModelInventory.build(missing)
        precondition(entry("inkling-llm", in: missingEntries).action == .installInkling)
        precondition(entry("inkling-llm", in: missingEntries).secondaryAction == nil)
        precondition(entry("voice-vad", in: missingEntries).action == .installVoiceModels)
        precondition(entry("voice-asr-stream", in: missingEntries).action == .installVoiceModels)
        precondition(entry("voice-asr-final", in: missingEntries).action == .installVoiceModels)
        precondition(entry("voice-turn", in: missingEntries).action == .installVoiceModels)
        precondition(entry("voice-tts", in: missingEntries).action == .installVoiceModels)
        precondition(entry("locomo-music", in: missingEntries).action == .installLocomo)
        precondition(entry("local-builder", in: missingEntries).action == nil)

        // 2. Downloaded voice + installed Inkling but stopped -> Start / Retry actions; Locomo installing -> no action
        var stopped = missing
        stopped.speech.modelsDownloaded = true
        stopped.inkling.checkpointInstalled = true
        stopped.inkling.runtimeInstalled = true
        stopped.locomo.installing = true
        stopped.builder.nanoUnavailable = true
        let stoppedEntries = LocalModelInventory.build(stopped)
        precondition(entry("inkling-llm", in: stoppedEntries).action == .retryInkling)
        precondition(entry("inkling-llm", in: stoppedEntries).secondaryAction == .openInklingFolder)
        precondition(entry("voice-vad", in: stoppedEntries).action == .startVoiceModels)
        precondition(entry("voice-tts", in: stoppedEntries).action == .startVoiceModels)
        precondition(entry("locomo-music", in: stoppedEntries).state == .downloading)
        precondition(entry("locomo-music", in: stoppedEntries).action == nil)
        precondition(entry("local-builder", in: stoppedEntries).action == .retryInkling)

        // 3. Running models -> no install/start/retry actions
        var running = stopped
        running.inkling.ready = true
        running.speech.voiceReady = true
        running.locomo.installing = false
        running.locomo.appInstalled = true
        let runningEntries = LocalModelInventory.build(running)
        precondition(entry("inkling-llm", in: runningEntries).action == nil)
        precondition(entry("voice-vad", in: runningEntries).action == nil)
        precondition(entry("locomo-music", in: runningEntries).action == nil)

        // 4. InklingAssetInstaller: bundle folder, single checkpoint folder, and unrecognized folder
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("violet-inkling-import-" + UUID().uuidString)
        let appSupport = root.appendingPathComponent("Support", isDirectory: true)
        let srcCheckpoint = root.appendingPathComponent("my-ckpt", isDirectory: true)
        let srcRuntime = root.appendingPathComponent("nano-src", isDirectory: true)
        let srcEmpty = root.appendingPathComponent("empty", isDirectory: true)
        try fm.createDirectory(at: appSupport, withIntermediateDirectories: true)
        try fm.createDirectory(at: srcCheckpoint, withIntermediateDirectories: true)
        try fm.createDirectory(at: srcRuntime.appendingPathComponent("tools", isDirectory: true), withIntermediateDirectories: true)
        try fm.createDirectory(at: srcEmpty, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        // Unrecognized folder throws
        do {
            _ = try InklingAssetInstaller.install(from: srcEmpty, appSupport: appSupport)
            fatalError("Expected unrecognizedFolder error")
        } catch let err as InklingAssetInstaller.ImportError {
            precondition(err == .unrecognizedFolder)
        }

        // Import checkpoint alone -> partial success
        try Data(#"{"_name_or_path": "inkling-2-mini-test"}"#.utf8).write(to: srcCheckpoint.appendingPathComponent("config.json"))
        let part1 = try InklingAssetInstaller.install(from: srcCheckpoint, appSupport: appSupport)
        precondition(part1.importedComponents == ["checkpoint"])
        precondition(part1.inspection.checkpointInstalled && !part1.inspection.runtimeInstalled && !part1.isComplete)

        // Import runtime -> complete!
        let nanoBin = srcRuntime.appendingPathComponent("nano")
        try Data("#!/bin/sh\n".utf8).write(to: nanoBin)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: nanoBin.path)
        try Data("# adapter".utf8).write(to: srcRuntime.appendingPathComponent("tools/inkling_adapter.py"))
        let part2 = try InklingAssetInstaller.install(from: srcRuntime, appSupport: appSupport)
        precondition(part2.importedComponents == [InklingAssetProbe.runtimeDirectoryName])
        precondition(part2.isComplete && part2.inspection.checkpointLabel == "inkling-2-mini-test")
    }

    private static func testDiskProbes() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("violet-models-test-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        // Inkling probe
        let inklingDir = root.appendingPathComponent("Violet Agent/Inkling", isDirectory: true)
        let ckpt = inklingDir.appendingPathComponent("checkpoint", isDirectory: true)
        let draft = inklingDir.appendingPathComponent("draft", isDirectory: true)
        let runtimeTools = inklingDir.appendingPathComponent("\(InklingAssetProbe.runtimeDirectoryName)/tools", isDirectory: true)
        precondition(!InklingAssetProbe.needsRuntimeUpgrade(appSupport: root, environment: [:]))
        try fm.createDirectory(at: ckpt, withIntermediateDirectories: true)
        try fm.createDirectory(at: draft, withIntermediateDirectories: true)
        try fm.createDirectory(at: inklingDir.appendingPathComponent("nanoattention-0.3.4"), withIntermediateDirectories: true)
        try Data(#"{"_name_or_path": "inkling-2-mini-fp8", "model_type": "qwen2"}"#.utf8)
            .write(to: ckpt.appendingPathComponent("config.json"))
        precondition(InklingAssetProbe.needsRuntimeUpgrade(appSupport: root, environment: [:]))
        precondition(!InklingAssetProbe.needsRuntimeUpgrade(appSupport: root,
            environment: ["VIOLET_INKLING_SNAPSHOT": "/custom/checkpoint"]))
        try fm.createDirectory(at: runtimeTools, withIntermediateDirectories: true)
        precondition(!InklingAssetProbe.needsRuntimeUpgrade(appSupport: root, environment: [:]))
        try Data("stub".utf8).write(to: draft.appendingPathComponent("model.safetensors"))
        try Data("# adapter".utf8).write(to: runtimeTools.appendingPathComponent("inkling_adapter.py"))
        let nanoBin = inklingDir.appendingPathComponent("\(InklingAssetProbe.runtimeDirectoryName)/nano")
        try Data("#!/bin/sh\n".utf8).write(to: nanoBin)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: nanoBin.path)

        let inspected = InklingAssetProbe.inspect(appSupport: root, environment: ["VIOLET_INKLING_CONTEXT": "16384"])
        precondition(inspected.checkpointInstalled)
        precondition(inspected.runtimeInstalled)
        precondition(inspected.hasDraft)
        precondition(inspected.checkpointLabel == "inkling-2-mini-fp8")
        precondition(inspected.contextLength == 16384)

        // Locomo probe
        let locomoDir = root.appendingPathComponent("com.locomomusic.mac/runtime-cpp-q8", isDirectory: true)
        try fm.createDirectory(at: locomoDir, withIntermediateDirectories: true)
        try Data(#"{"phase":"ready","ready":true,"running":false,"message":"Local C++ Q8 music runtime ready."}"#.utf8)
            .write(to: locomoDir.appendingPathComponent("setup-state.json"))
        try Data(#"{"schemaVersion":2,"models":{"repository":"Serveurperso/ACE-Step-1.5-GGUF","files":[{"fileName":"acestep-5Hz-lm-4B-Q8_0.gguf","role":"language-planner","quantization":"Q8_0","bytes":4457323648}]}}"#.utf8)
            .write(to: locomoDir.appendingPathComponent("runtime-manifest.json"))

        let locomo = LocomoRuntimeProbe.inspect(
            appSupport: root,
            appInstalled: true,
            appRunning: false,
            installing: false,
            generating: false
        )
        precondition(locomo.repository == "Serveurperso/ACE-Step-1.5-GGUF")
        precondition(locomo.files.count == 1)
        precondition(locomo.setupReady)
    }

    private static func testHostMergeAndSummary() throws {
        var phoneA = LocalModelsInput()
        phoneA.inkling.ready = true
        phoneA.speech.voiceReady = true
        phoneA.speech.online = false
        phoneA.shield.modelState = "off"

        var phoneB = LocalModelsInput()
        phoneB.inkling.ready = true
        phoneB.speech.voiceReady = true
        phoneB.speech.online = true
        phoneB.speech.activity = "speaking"
        phoneB.shield = ShieldTelemetrySnapshot(
            modelState: "EmbeddingGemma 2 (270M, int8) + hybrid head",
            computeUnits: "CPU+GPU",
            linkUp: true,
            windowsScored: 5,
            lastLatencyMs: 29
        )

        let merged = LocalModelInventory.mergeHost([
            LocalModelInventory.build(phoneA),
            LocalModelInventory.build(phoneB),
        ])
        precondition(entry("voice-tts", in: merged).state == .running)
        precondition(entry("violet-shield", in: merged).state == .running)
        precondition(entry("voice-vad", in: merged).state == .ready)

        let summary = LocalModelsSummary(entries: merged)
        // Inkling, Phonon TTS, and Shield are running. The other speech models are loaded and ready.
        precondition(summary.runningCount == 3, "expected 3 running, got \(summary.runningCount)")
        precondition(summary.loadedCount == 7, "expected 7 loaded, got \(summary.loadedCount)")
        precondition(summary.shortLabel == "3 running · 7 loaded", "got \(summary.shortLabel)")
    }

    private static func testPurposeGrouping() throws {
        var input = LocalModelsInput()
        input.voiceBackendIsBro = true
        input.bro = BroRuntimeSnapshot(
            selected: true,
            hasPairToken: true,
            endpoint: "wss://127.0.0.1:9443/violet/voice",
            connecting: false,
            connected: true,
            ready: true,
            muted: false,
            speaking: false,
            modelLabel: "GPT-6 Luna",
            activity: "listening"
        )
        input.shield.modelState = "off"
        input.locomo = LocomoRuntimeSnapshot(
            appInstalled: true,
            appRunning: true,
            repository: "Serveurperso/ACE-Step-1.5-GGUF",
            files: [LocomoManifestFile(fileName: "model.gguf", role: "dit", quantization: "Q8_0", bytes: 1024)],
            setupReady: true
        )
        let summary = LocalModelsSummary(entries: LocalModelInventory.build(input))
        let groups = summary.groupedByPurpose
        precondition(groups.count == 5, "expected 5 purpose categories, got \(groups.count)")
        // Active/loaded categories (Voice + Music) must float above unused ones.
        precondition(groups[0].category == .broVoice && groups[0].hasActivity)
        precondition(groups[1].category == .music && groups[1].hasActivity)
        precondition(groups[2].category == .localVoice && !groups[2].hasActivity)
        precondition(groups[3].category == .appBuilding && !groups[3].hasActivity)
        precondition(groups[4].category == .safetyAndSystem && !groups[4].hasActivity)
        precondition(groups[2].entries.count == 6, "expected 6 local voice entries, got \(groups[2].entries.count)")
    }
}
