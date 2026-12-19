// Dictation on the Mac: what you say into this Mac's microphone becomes the message, recognised on the Mac where it
// can be, and its loudness drives the ring. The level is smoothed as ChatGPT smooths its own (0.8 per sample, read
// with REA, taste/chatgpt-study.md). Only while you hold the composer's microphone on.
import AVFoundation
import Combine
import Speech
import SwiftUI

final class Dictation: ObservableObject {
    enum Provider: String, CaseIterable {
        case apple, hex

        var title: String { self == .apple ? "Apple Speech" : "Hex (on-device)" }
    }

    @Published private(set) var provider: Provider
    @Published private(set) var starting = false
    @Published private(set) var listening = false
    @Published private(set) var processing = false
    @Published private(set) var text = ""
    /// loudness now, 0 to 1
    @Published private(set) var level: Double = 0
    @Published private(set) var problem: String?
    /// the last second or so of loudness, newest last, for a meter
    @Published private(set) var history = [Double](repeating: 0, count: 44)

    let allowsHex: Bool
    private static let providerKey = "composerDictationEngine"
    /// Keep the draft and the microphone available only to this job until the recording is transcribed or cancelled.
    var hexBusy: Bool { provider == .hex && (starting || listening || processing) }
    var canChooseProvider: Bool { allowsHex && !starting && !listening && !processing }

    private let engine = AVAudioEngine()
    private var request: SFSpeechAudioBufferRecognitionRequest?
    private var task: SFSpeechRecognitionTask?
    private let recognizer = SFSpeechRecognizer()
    private var smoothed: Float = 0
    /// which listening this is, so a late answer from an earlier one cannot stop it
    private var session = UUID()
    /// on-device recognition failed before it heard anything: use Apple's server recognition from now on
    private var serverOnly = false

    private struct HexRecording {
        let configuration: HexConfiguration
        let directory: URL
        let recorder: AVAudioRecorder
    }

    private var hexRecording: HexRecording?
    private var hexMeter: Timer?
    private var hexJob: HexTranscriptionJob?
    private var hexCompletion: ((String) -> Void)?
    private static let maxRecording: TimeInterval = 60

    init(allowsHex: Bool = false) {
        self.allowsHex = allowsHex
        if allowsHex {
            let setting = AgentIsolation.commandLineValue("--dictation-engine")
                ?? AgentIsolation.defaults.string(forKey: Self.providerKey)
            provider = setting.flatMap(Provider.init(rawValue:)) ?? .apple
        } else {
            provider = .apple
        }
    }

    deinit {
        hexJob?.cancel()
        hexMeter?.invalidate()
        if let recording = hexRecording {
            recording.recorder.stop()
            try? FileManager.default.removeItem(at: recording.directory)
        }
        if engine.isRunning {
            engine.stop()
            engine.inputNode.removeTap(onBus: 0)
        }
        task?.cancel()
    }

    func chooseProvider(_ choice: Provider) {
        guard canChooseProvider else { return }
        provider = choice
        AgentIsolation.defaults.set(choice.rawValue, forKey: Self.providerKey)
        problem = nil
    }

    func toggle() { listening ? stop() : start() }

    func start(onHexTranscript: ((String) -> Void)? = nil) {
        guard !listening, !starting, !processing else { return }
        starting = true
        problem = nil
        let now = UUID()
        session = now
        if provider == .hex {
            startHex(session: now, completion: onHexTranscript)
            return
        }
        SFSpeechRecognizer.requestAuthorization { [weak self] status in
            DispatchQueue.main.async { [weak self] in
                guard let self, self.session == now else { return }
                guard status == .authorized else {
                    self.starting = false
                    self.problem = "Allow Speech Recognition for Violet Agent in System Settings › Privacy & Security."
                    return
                }
                AVCaptureDevice.requestAccess(for: .audio) { [weak self] ok in
                    DispatchQueue.main.async { [weak self] in
                        guard let self, self.session == now else { return }
                        self.starting = false
                        guard ok else {
                            self.problem = "Allow the microphone for Violet Agent in System Settings › Privacy & Security."
                            return
                        }
                        self.begin()
                    }
                }
            }
        }
    }

    private func begin() {
        guard let recognizer, recognizer.isAvailable else { problem = "Dictation isn’t available on this Mac right now."; return }
        let request = SFSpeechAudioBufferRecognitionRequest()
        request.shouldReportPartialResults = true
        let onDevice = recognizer.supportsOnDeviceRecognition && !serverOnly
        request.requiresOnDeviceRecognition = onDevice
        self.request = request
        text = ""
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        input.removeTap(onBus: 0)
        input.installTap(onBus: 0, bufferSize: 1024, format: format) { [weak self] buffer, _ in
            self?.request?.append(buffer)
            self?.measure(buffer)
        }
        do {
            engine.prepare()
            try engine.start()
        } catch {
            problem = "The microphone couldn’t start: \(error.localizedDescription)"
            input.removeTap(onBus: 0)
            return
        }
        listening = true
        let now = UUID()
        session = now
        task = recognizer.recognitionTask(with: request) { [weak self] result, error in
            DispatchQueue.main.async {
                guard let self, self.session == now else { return }
                if let result { self.text = result.bestTranscription.formattedString }
                if let error, onDevice, self.text.isEmpty {
                    // the Mac could not recognise on the device (its speech model may not be there yet): once more, through Apple
                    NSLog("Violet dictation: on-device recognition failed (%@); trying server recognition", error.localizedDescription)
                    self.serverOnly = true
                    self.finishApple()
                    self.start()
                    return
                }
                if let error { NSLog("Violet dictation: %@", error.localizedDescription) }
                if error != nil || result?.isFinal == true { self.finishApple() }
            }
        }
    }

    private func startHex(session now: UUID, completion: ((String) -> Void)?) {
        guard let configuration = HexConfiguration.resolve() else {
            starting = false
            problem = HexTranscriptionFailure.unavailable.localizedDescription
            return
        }
        text = ""
        hexCompletion = completion
        AVCaptureDevice.requestAccess(for: .audio) { [weak self] ok in
            DispatchQueue.main.async { [weak self] in
                guard let self, self.session == now else { return }
                self.starting = false
                guard ok else {
                    self.hexCompletion = nil
                    self.problem = "Allow the microphone for Violet Agent in System Settings › Privacy & Security."
                    return
                }
                self.beginHex(configuration: configuration)
            }
        }
    }

    private func beginHex(configuration: HexConfiguration) {
        let fm = FileManager.default
        let directory = fm.temporaryDirectory.appendingPathComponent("violet-hex-\(UUID().uuidString)", isDirectory: true)
        let audio = directory.appendingPathComponent("recording.wav")
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            let settings: [String: Any] = [
                AVFormatIDKey: kAudioFormatLinearPCM, AVSampleRateKey: 16_000, AVNumberOfChannelsKey: 1,
                AVLinearPCMBitDepthKey: 16, AVLinearPCMIsFloatKey: false, AVLinearPCMIsBigEndianKey: false
            ]
            let recorder = try AVAudioRecorder(url: audio, settings: settings)
            recorder.isMeteringEnabled = true
            guard recorder.prepareToRecord() else { throw CocoaError(.fileWriteUnknown) }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: audio.path)
            guard recorder.record(forDuration: Self.maxRecording) else { throw CocoaError(.fileWriteUnknown) }
            hexRecording = HexRecording(configuration: configuration, directory: directory, recorder: recorder)
            smoothed = 0
            listening = true
            // AVAudioRecorder stops automatically at the limit. The timer samples the meter and sends that finished recording.
            let meter = Timer(timeInterval: 0.05, repeats: true) { [weak self] _ in self?.measureHex() }
            hexMeter = meter
            RunLoop.main.add(meter, forMode: .common)
        } catch {
            try? fm.removeItem(at: directory)
            hexCompletion = nil
            problem = "The microphone couldn’t record for Hex: \(error.localizedDescription)"
        }
    }

    private func measureHex() {
        guard let recording = hexRecording else { return }
        guard recording.recorder.isRecording else { stopHex(); return }
        recording.recorder.updateMeters()
        let db = recording.recorder.averagePower(forChannel: 0)
        smoothed = 0.8 * smoothed + 0.2 * max(0, min(1, (db + 80) / 70))
        updateHistory(Double(smoothed))
    }

    private func stopHex() {
        guard let recording = hexRecording else { return }
        hexMeter?.invalidate()
        hexMeter = nil
        recording.recorder.stop()
        hexRecording = nil
        listening = false
        resetMeter()
        processing = true
        let job = HexTranscriptionJob()
        hexJob = job
        let now = session
        // The worker owns the private directory until the CLI exits, including on cancellation.
        let directory = recording.directory
        let configuration = recording.configuration
        let audio = recording.recorder.url
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = job.run(configuration: configuration, audio: audio)
            try? FileManager.default.removeItem(at: directory)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.session == now else { return }
                self.hexJob = nil
                let completion = self.hexCompletion
                self.hexCompletion = nil
                switch result {
                case .success(let said): completion?(said)
                case .failure(let failure): self.problem = failure.localizedDescription
                }
                self.processing = false
            }
        }
    }

    /// Loudness in decibels, mapped from −80…−10 dB to 0…1 and smoothed.
    private func measure(_ buffer: AVAudioPCMBuffer) {
        guard let data = buffer.floatChannelData?[0] else { return }
        let n = Int(buffer.frameLength)
        guard n > 0 else { return }
        var sum: Float = 0
        for i in 0..<n { sum += data[i] * data[i] }
        let db = 20 * log10(max(sqrt(sum / Float(n)), 0.000_01))
        let raw = max(0, min(1, (db + 80) / 70))
        smoothed = 0.8 * smoothed + 0.2 * raw
        let value = Double(smoothed)
        DispatchQueue.main.async { self.updateHistory(value) }
    }

    private func updateHistory(_ value: Double) {
        level = value
        history.removeFirst()
        history.append(value)
    }

    private func resetMeter() {
        level = 0
        history = [Double](repeating: 0, count: history.count)
    }

    /// For rehearsing voice chat: words as if heard.
    func pretend(_ said: String) { text = said }

    func stop() {
        if provider == .hex {
            stopHex()
        } else {
            request?.endAudio()
            finishApple()
        }
    }

    /// Stops and forgets what was heard.
    func cancel() {
        session = UUID()
        starting = false
        if provider == .hex {
            hexMeter?.invalidate()
            hexMeter = nil
            if let recording = hexRecording {
                recording.recorder.stop()
                try? FileManager.default.removeItem(at: recording.directory)
            }
            hexRecording = nil
            hexJob?.cancel()
            hexJob = nil
            hexCompletion = nil
            listening = false
            processing = false
            resetMeter()
        } else {
            finishApple()
        }
        text = ""
    }

    private func finishApple() {
        guard listening else { return }
        session = UUID()
        engine.stop()
        engine.inputNode.removeTap(onBus: 0)
        task?.finish()
        task = nil
        request = nil
        listening = false
        resetMeter()
    }
}
