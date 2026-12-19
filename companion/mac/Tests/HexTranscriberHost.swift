import Foundation

@main struct HexTranscriberHost {
    static func main() throws {
        let testDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("violet-hex-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: testDirectory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: testDirectory) }
        let audio = testDirectory.appendingPathComponent("test recording.wav")
        try Data().write(to: audio)
        func script(_ name: String, _ code: String) throws -> HexConfiguration {
            let path = testDirectory.appendingPathComponent(name)
            try ("#!/bin/sh\n" + code + "\n").write(to: path, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path.path)
            return HexConfiguration(executable: path, supportDirectory: testDirectory.path, model: "fixture-model")
        }
        let okay = try script("okay", """
        test "$1" = transcribe && test "$2" = "\(audio.path)" && test "$3" = --json && test "$4" = --model && test "$5" = fixture-model && test "$HEX_APPLICATION_SUPPORT_DIR" = "\(testDirectory.path)" || exit 2
        printf '{"version":6,"status":"transcript","text":"  local speech  "}'
        """)
        let cli = HexConfiguration.resolve(environment: ["VIOLET_HEX_EXECUTABLE": "/missing", "VIOLET_HEX_SUPPORT_DIR": "/other"],
            arguments: ["VioletAgent", "--hex-executable", okay.executable.path, "--hex-support-dir=\(testDirectory.path)", "--hex-model", "fixture-model"])
        precondition(cli?.executable == okay.executable && cli?.supportDirectory == testDirectory.path && cli?.model == "fixture-model")
        let env = HexConfiguration.resolve(environment: ["VIOLET_HEX_EXECUTABLE": okay.executable.path, "VIOLET_HEX_SUPPORT_DIR": testDirectory.path], arguments: [])
        precondition(env?.executable == okay.executable && env?.supportDirectory == testDirectory.path)
        precondition(HexConfiguration.resolve(environment: ["VIOLET_HEX_EXECUTABLE": okay.executable.path, "VIOLET_HEX_SUPPORT_DIR": "relative"], arguments: []) == nil)
        let success = HexTranscriptionJob().run(configuration: okay, audio: audio, timeout: 3)
        precondition((try? success.get()) == "local speech")
        let missing = try script("missing", "printf '{\"version\":6,\"status\":\"error\",\"code\":\"model-unavailable\"}'; exit 1")
        precondition(HexTranscriptionJob().run(configuration: missing, audio: audio) == .failure(.modelUnavailable))
        let silent = try script("silent", "exit 4")
        precondition(HexTranscriptionJob().run(configuration: silent, audio: audio) == .failure(.noSpeech))
        let malformed = try script("malformed", "printf 'not json'")
        precondition(HexTranscriptionJob().run(configuration: malformed, audio: audio) == .failure(.invalidReply))
        let sleeping = try script("sleeping", "exec sleep 30")
        precondition(HexTranscriptionJob().run(configuration: sleeping, audio: audio, timeout: 0.1) == .failure(.timedOut))
        let cancelled = HexTranscriptionJob()
        cancelled.cancel()
        precondition(cancelled.run(configuration: okay, audio: audio) == .failure(.interrupted))
        let midFlight = HexTranscriptionJob()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.25) { midFlight.cancel() }
        precondition(midFlight.run(configuration: sleeping, audio: audio) == .failure(.interrupted))
        let remaining = try FileManager.default.contentsOfDirectory(atPath: testDirectory.path)
        precondition(remaining.allSatisfy { !$0.hasPrefix("hex-result") })
        print("HexTranscriberHost passed: local process, exact argv, result, no speech, missing model, malformed output, cancel, timeout and cleanup")
    }
}
