// Direct, text-chat access to Mistral 5 Nano. No tools or agent/phone history.
import Foundation

enum MistralEffort: String, CaseIterable, Identifiable {
    case low, high, max

    var id: String { rawValue }
    var label: String { rawValue.capitalized }
}

struct MistralReply {
    // Preserve the provider's reasoning chunks for the next turn.
    let message: [String: Any]
    let text: String
    let truncated: Bool
}

enum MistralAPIError: LocalizedError {
    case http(Int)
    case invalidResponse
    case noAnswer

    var errorDescription: String? {
        switch self {
        case .http(401), .http(403): return "Mistral did not accept your API key or account access."
        case .http(402): return "Your Mistral account needs API credits."
        case .http(429): return "Mistral is receiving too many requests. Try again shortly."
        case .http(let status): return "Mistral could not answer (HTTP \(status))."
        case .invalidResponse: return "Mistral returned an unreadable reply."
        case .noAnswer: return "Mistral did not return a final answer. Try asking again."
        }
    }
}

/// Do not forward credentials or chat messages to redirects.
private final class MistralRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct MistralAPI {
    static let model = "mistral-5-0-nano"
    static let name = "Mistral 5 Nano"
    static let endpoint = URL(string: "https://api.mistral.ai/v1/chat/completions")!

    private let session: URLSession
    init(session: URLSession = URLSession(configuration: .ephemeral)) {
        self.session = session
    }

    static func request(key: String, messages: [[String: Any]], effort: MistralEffort) throws -> URLRequest {
        var request = URLRequest(url: endpoint, timeoutInterval: 180)
        request.httpMethod = "POST"
        request.setValue("Bearer " + key, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "model": model, "messages": messages, "reasoning_effort": effort.rawValue,
            "max_tokens": 16_384, "stream": false
        ])
        return request
    }

    func answer(key: String, messages: [[String: Any]], effort: MistralEffort) async throws -> MistralReply {
        let request = try Self.request(key: key, messages: messages, effort: effort)
        let (data, response) = try await session.data(for: request, delegate: MistralRedirectPolicy())
        guard let http = response as? HTTPURLResponse else { throw MistralAPIError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else { throw MistralAPIError.http(http.statusCode) }
        return try Self.parse(data)
    }

    static func parse(_ data: Data) throws -> MistralReply {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let choices = object["choices"] as? [[String: Any]], let choice = choices.first,
              let message = choice["message"] as? [String: Any],
              message["role"] as? String == "assistant", let content = message["content"] else {
            throw MistralAPIError.invalidResponse
        }

        let text: String
        if let string = content as? String {
            text = string
        } else if let chunks = content as? [[String: Any]] {
            text = chunks.filter { $0["type"] as? String == "text" }
                .compactMap { $0["text"] as? String }.joined()
        } else {
            throw MistralAPIError.invalidResponse
        }
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MistralAPIError.noAnswer
        }
        return MistralReply(message: message, text: text, truncated: choice["finish_reason"] as? String == "length")
    }
}
