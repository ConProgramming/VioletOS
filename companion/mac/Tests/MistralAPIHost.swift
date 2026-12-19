import Foundation

@main
enum MistralAPIHost {
    static func main() async throws {
        let messages: [[String: Any]] = [["role": "user", "content": "What is 2 + 2?"]]
        let request = try MistralAPI.request(key: "test-key", messages: messages, effort: .low)
        precondition(request.url?.absoluteString == "https://api.mistral.ai/v1/chat/completions")
        precondition(request.httpMethod == "POST")
        precondition(request.value(forHTTPHeaderField: "Authorization") == "Bearer test-key")
        let body = try JSONSerialization.jsonObject(with: request.httpBody!) as! [String: Any]
        precondition(body["model"] as? String == "mistral-5-0-nano")
        precondition(body["reasoning_effort"] as? String == "low")
        precondition((body["messages"] as? [[String: String]])?.count == 1)

        // Nano is always a reasoning model: keep the full assistant message for the next turn,
        // but show only final text to the user.
        let reply = try MistralAPI.parse(Data("""
        {"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":[
          {"type":"thinking","thinking":[{"type":"text","text":"Hidden reasoning"}]},
          {"type":"text","text":"Four."}
        ]}}]}
        """.utf8))
        precondition(reply.text == "Four.")
        precondition(!reply.truncated)
        let followup = messages + [reply.message, ["role": "user", "content": "And 2 + 3?"]]
        let next = try MistralAPI.request(key: "test-key", messages: followup, effort: .max)
        let nextBody = try JSONSerialization.jsonObject(with: next.httpBody!) as! [String: Any]
        let nextMessages = nextBody["messages"] as! [[String: Any]]
        let chunks = nextMessages[1]["content"] as! [[String: Any]]
        precondition(chunks.count == 2 && chunks[0]["type"] as? String == "thinking")
        precondition(nextBody["reasoning_effort"] as? String == "max")

        let plain = try MistralAPI.parse(Data("""
        {"choices":[{"finish_reason":"length","message":{"role":"assistant","content":"Partial answer"}}]}
        """.utf8))
        precondition(plain.text == "Partial answer" && plain.truncated)
        do {
            _ = try MistralAPI.parse(Data("""
            {"choices":[{"finish_reason":"length","message":{"role":"assistant","content":[{"type":"thinking","thinking":[]}]}}]}
            """.utf8))
            preconditionFailure("A reasoning-only response must not appear as a final answer")
        } catch MistralAPIError.noAnswer {}
        do {
            _ = try MistralAPI.parse(Data("{}".utf8))
            preconditionFailure("Malformed response was accepted")
        } catch MistralAPIError.invalidResponse {}
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubMistralProtocol.self]
        let api = MistralAPI(session: URLSession(configuration: configuration))
        let received = try await api.answer(key: "test-key", messages: messages, effort: .high)
        precondition(received.text == "Mocked response.")
        do {
            _ = try await api.answer(key: "bad-key", messages: messages, effort: .low)
            preconditionFailure("HTTP error was accepted as an answer")
        } catch MistralAPIError.http(401) {}
        print("MistralAPIHost: ok")
    }
}

private final class StubMistralProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let accepted = request.value(forHTTPHeaderField: "Authorization") == "Bearer test-key"
        let response = HTTPURLResponse(url: request.url!, statusCode: accepted ? 200 : 401,
                                       httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        let reply = accepted
            ? #"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"Mocked response."}}]}"#
            : #"{"error":"Invalid key"}"#
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
