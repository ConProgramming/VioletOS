import Darwin
import Foundation

/// Uses Hex's noninteractive file transcription command. The user chooses the
/// provider before recording. No clipboard automation or shell is involved.
struct HexConfiguration: Sendable {
    let executable: URL
    let supportDirectory: String?
    let model: String?

    static func resolve(environment: [String: String] = ProcessInfo.processInfo.environment,
                        arguments: [String] = CommandLine.arguments) -> Self? {
        let pathSetting = AgentIsolation.commandLineValue("--hex-executable", arguments: arguments)
            ?? environment["VIOLET_HEX_EXECUTABLE"] ?? "/Applications/Hex.app/Contents/MacOS/hex"
        let path = (pathSetting as NSString).expandingTildeInPath
        guard path.hasPrefix("/"), FileManager.default.isExecutableFile(atPath: path) else { return nil }
        let directorySetting = AgentIsolation.commandLineValue("--hex-support-dir", arguments: arguments)
            ?? environment["VIOLET_HEX_SUPPORT_DIR"]
        let directory = directorySetting.map { ($0 as NSString).expandingTildeInPath }
        guard directory == nil || directory?.hasPrefix("/") == true else { return nil }
        return Self(executable: URL(fileURLWithPath: path), supportDirectory: directory,
                    model: AgentIsolation.commandLineValue("--hex-model", arguments: arguments)
                        ?? environment["VIOLET_HEX_MODEL"])
    }

    func arguments(audio: URL) -> [String] {
        var args = ["transcribe", audio.path, "--json"]
        if let model, !model.isEmpty { args += ["--model", model] }
        return args
    }

    func environment(base: [String: String] = ProcessInfo.processInfo.environment) -> [String: String] {
        var result = base
        if let supportDirectory { result["HEX_APPLICATION_SUPPORT_DIR"] = supportDirectory }
        return result
    }
}

enum HexTranscriptionFailure: Error, LocalizedError, Equatable {
    case unavailable, modelUnavailable, noSpeech, busy, invalidReply, interrupted, timedOut, failed

    var errorDescription: String? {
        switch self {
        case .unavailable: return "Hex isn't available. Install Hex or choose Apple Speech."
        case .modelUnavailable: return "The Hex speech model isn't ready. Download a model in Hex, then try again."
        case .noSpeech: return "Hex didn't hear any speech. Try again."
        case .busy: return "Hex is busy. Try again when its current transcription finishes."
        case .invalidReply: return "Hex returned an unexpected transcription response."
        case .interrupted: return "Dictation was cancelled."
        case .timedOut: return "Hex transcription took too long. Try a shorter recording."
        case .failed: return "Hex couldn't transcribe this recording. Check the model in Hex."
        }
    }

    static func decode(_ data: Data, exitStatus: Int32) -> Result<String, Self> {
        struct Reply: Decodable {
            let version: Int
            let status: String
            let text: String?
            let code: String?
        }
        if exitStatus == 4 { return .failure(.noSpeech) }
        if exitStatus == 130 { return .failure(.interrupted) }
        guard data.count <= 1024 * 1024,
              let reply = try? JSONDecoder().decode(Reply.self, from: data),
              reply.version == 6 else { return .failure(exitStatus == 0 ? .invalidReply : .failed) }
        if reply.status == "error" {
            switch reply.code {
            case "model-unavailable", "model-not-ready", "not-installed": return .failure(.modelUnavailable)
            case "no-speech": return .failure(.noSpeech)
            case "busy", "queue-full", "resource-exhausted": return .failure(.busy)
            default: return .failure(.failed)
            }
        }
        guard exitStatus == 0, reply.status == "transcript", let text = reply.text else {
            return .failure(.invalidReply)
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? .failure(.noSpeech) : .success(trimmed)
    }
}

/// A recording is short and the Hex process is owned by this job. Cancellation
/// and timeout interrupt that child so it can tear down its embedded service.
final class HexTranscriptionJob: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    private var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func run(configuration: HexConfiguration, audio: URL, timeout: TimeInterval = 120) -> Result<String, HexTranscriptionFailure> {
        guard !isCancelled else { return .failure(.interrupted) }
        let output = audio.deletingLastPathComponent().appendingPathComponent("hex-result-\(UUID().uuidString).json")
        let fm = FileManager.default
        guard fm.createFile(atPath: output.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              let handle = try? FileHandle(forWritingTo: output) else { return .failure(.failed) }
        defer {
            try? handle.close()
            try? fm.removeItem(at: output)
        }

        let process = Process()
        process.executableURL = configuration.executable
        process.arguments = configuration.arguments(audio: audio)
        process.environment = configuration.environment()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = handle
        process.standardError = FileHandle.nullDevice
        let ended = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in ended.signal() }

        do { try process.run() } catch { return .failure(.unavailable) }

        let deadline = Date().addingTimeInterval(max(0, timeout))
        while ended.wait(timeout: .now() + 0.1) == .timedOut {
            if isCancelled || Date() >= deadline {
                let failure: HexTranscriptionFailure = isCancelled ? .interrupted : .timedOut
                if process.isRunning { process.interrupt() }
                if ended.wait(timeout: .now() + 2) == .timedOut {
                    if process.isRunning { process.terminate() }
                    if ended.wait(timeout: .now() + 2) == .timedOut, process.isRunning {
                        kill(process.processIdentifier, SIGKILL)
                        _ = ended.wait(timeout: .now() + 1)
                    }
                }
                return .failure(failure)
            }
        }
        guard !isCancelled else { return .failure(.interrupted) }
        guard let size = (try? fm.attributesOfItem(atPath: output.path)[.size]) as? NSNumber,
              size.intValue <= 1024 * 1024, let data = try? Data(contentsOf: output) else {
            return .failure(.invalidReply)
        }
        return HexTranscriptionFailure.decode(data, exitStatus: process.terminationStatus)
    }
}
