import Security
import SwiftUI

/// The hosted model uses a separate Keychain entry for each companion support profile.
private struct MistralKeychain {
    let service = (Bundle.main.bundleIdentifier ?? "com.immortal.violet.agent") + ".mistral"
    let account = AgentIsolation.scopeTag() ?? "default"

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    struct Failure: LocalizedError {
        var errorDescription: String? { "Violet could not access your Mistral key in the macOS Keychain." }
    }

    func load() throws -> String? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data,
              let key = String(data: data, encoding: .utf8), !key.isEmpty else { throw Failure() }
        return key
    }

    func save(_ key: String) throws {
        let data = Data(key.utf8)
        var status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var attributes = query
            attributes[kSecValueData as String] = data
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw Failure() }
    }

    func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure() }
    }
}

/// The Mistral-only session lives while this Mac app is running. It never reads the
/// paired phone's chat, the local agent's history, or a ChatGPT conversation.
@MainActor
private final class MistralChat: ObservableObject {
    static let shared = MistralChat()

    struct Line: Identifiable {
        let id = UUID()
        let user: Bool
        let text: String
    }

    @Published private(set) var lines: [Line] = []
    @Published private(set) var busy = false
    @Published private(set) var configured = false
    @Published private(set) var issue: String?
    @Published var draft = ""
    @Published var effort: MistralEffort = .low

    private let api = MistralAPI()
    private let keychain = MistralKeychain()
    private var conversationKey: String?
    private var messages: [[String: Any]] = []
    private var work: Task<Void, Never>?
    private var generation = UUID()

    func loadKey() {
        do {
            let key = try keychain.load()
            if conversationKey != key { clear() }
            conversationKey = key
            configured = key != nil
        } catch {
            configured = false
            issue = error.localizedDescription
        }
    }

    func saveKey(_ entered: String) -> Bool {
        let key = entered.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty, !key.contains(where: \.isWhitespace) else { return false }
        do {
            try keychain.save(key)
            clear()
            conversationKey = key
            configured = true
            return true
        } catch {
            issue = error.localizedDescription
            return false
        }
    }

    func removeKey() {
        do {
            try keychain.remove()
            clear()
            conversationKey = nil
            configured = false
        } catch { issue = error.localizedDescription }
    }

    func send() {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !busy else { return }
        let key: String
        do {
            guard let saved = try keychain.load() else {
                configured = false
                issue = "Add your Mistral API key first."
                return
            }
            // The entry might have been changed in Keychain Access while the app was open.
            // Never send a previous account's conversation with the new key.
            guard saved == conversationKey else {
                clear()
                conversationKey = saved
                draft = text
                issue = "Your Mistral API key changed. Review your message and send again."
                return
            }
            key = saved
        } catch {
            issue = error.localizedDescription
            return
        }

        issue = nil
        busy = true
        draft = ""
        lines.append(Line(user: true, text: text))
        let outgoing = messages + [["role": "user", "content": text]]
        let reasoning = effort
        let token = UUID()
        generation = token

        work = Task {
            do {
                let reply = try await api.answer(key: key, messages: outgoing, effort: reasoning)
                guard generation == token else { return }
                messages = outgoing + [reply.message]
                lines.append(Line(user: false, text: reply.text))
                if reply.truncated { issue = "This reply reached the output limit." }
            } catch {
                guard generation == token else { return }
                // Keep the message available to retry, without sending it twice in the history.
                lines.removeLast()
                if draft.isEmpty { draft = text }
                issue = (error as? MistralAPIError)?.localizedDescription ?? "Could not connect to Mistral. Try again."
            }
            busy = false
            work = nil
        }
    }

    func stop() {
        guard busy else { return }
        generation = UUID()
        work?.cancel()
        work = nil
        if let last = lines.popLast(), draft.isEmpty { draft = last.text }
        busy = false
        issue = "Request cancelled."
    }

    func clear() {
        stop()
        lines = []
        messages = []
        draft = ""
        issue = nil
    }
}

struct MistralChatView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var chat = MistralChat.shared
    @State private var key = ""
    @State private var editingKey = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(MistralAPI.name).font(Violet.display(28))
                    Text("Cloud · Public preview").font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                }
                Spacer()
                Button("Done") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
            }
            Text("Typed conversation hosted by Mistral. Only this chat is sent. Phone control, voice and app building use Violet's other models.")
                .font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                .fixedSize(horizontal: false, vertical: true)
            keyControls
            Divider()
            transcript
            if let issue = chat.issue {
                Text(issue).font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Picker("Reasoning", selection: $chat.effort) {
                    ForEach(MistralEffort.allCases) { effort in Text(effort.label).tag(effort) }
                }
                .fixedSize()
                Spacer()
                Button("New chat") { chat.clear() }.buttonStyle(Pill())
            }
            HStack(alignment: .bottom, spacing: 12) {
                TextField("Message Mistral", text: $chat.draft, axis: .vertical)
                    .font(Violet.text(15))
                    .textFieldStyle(.roundedBorder)
                    .lineLimit(1...6)
                    .disabled(!chat.configured || chat.busy || editingKey)
                    .accessibilityIdentifier("mistral.composer")
                if chat.busy {
                    Button("Stop") { chat.stop() }.buttonStyle(Pill())
                } else {
                    Button("Send") { chat.send() }
                        .buttonStyle(Pill(kind: .dark))
                        .keyboardShortcut(.return, modifiers: [.command])
                        .disabled(!chat.configured || editingKey || chat.draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .accessibilityIdentifier("mistral.send")
                }
            }
        }
        .padding(24)
        .frame(width: 560, height: 650)
        .foregroundStyle(Violet.ink)
        .background(Violet.ground)
        .onAppear { chat.loadKey() }
        .onDisappear { key = "" }
    }

    @ViewBuilder private var keyControls: some View {
        if chat.configured && !editingKey {
            HStack {
                Text("API key saved in Keychain").font(Violet.text(12.5))
                Spacer()
                Button("Replace") { editingKey = true }.buttonStyle(Pill())
                Button("Remove") { chat.removeKey() }.buttonStyle(Pill())
            }.disabled(chat.busy)
        } else {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    SecureField("Mistral API key", text: $key)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityIdentifier("mistral.api_key")
                    Button("Save key") {
                        if chat.saveKey(key) {
                            key = ""
                            editingKey = false
                        }
                    }
                    .buttonStyle(Pill())
                    .disabled(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    if editingKey {
                        Button("Cancel") { editingKey = false; key = "" }.buttonStyle(Pill())
                    }
                }
                Text(editingKey ? "Changing keys starts a new Mistral chat." : "The Mistral API requires its own account and may incur usage charges.")
                    .font(Violet.text(12)).foregroundStyle(Violet.inkSoft)
                Link("Get a Mistral API key", destination: URL(string: "https://console.mistral.ai/api-keys")!)
                    .font(Violet.text(12.5))
            }
        }
    }

    private var transcript: some View {
        ScrollViewReader { scroll in
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if chat.lines.isEmpty {
                        Text("Ask a question")
                            .font(Violet.display(22)).foregroundStyle(Violet.inkSoft)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text("This conversation is available until you clear it or quit the app.")
                            .font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                    }
                    ForEach(chat.lines) { line in
                        VStack(alignment: .leading, spacing: 5) {
                            Text(line.user ? "You" : MistralAPI.name)
                                .font(Violet.text(12).weight(.medium)).foregroundStyle(Violet.inkSoft)
                            Text(line.text).font(Violet.text(15))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .id(line.id)
                    }
                    if chat.busy {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Thinking…").font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                        }
                    }
                    Color.clear.frame(height: 1).id("bottom")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .onChange(of: chat.lines.count) { _, _ in scroll.scrollTo("bottom", anchor: .bottom) }
            .onChange(of: chat.busy) { _, _ in scroll.scrollTo("bottom", anchor: .bottom) }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
