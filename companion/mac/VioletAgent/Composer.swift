// The composer: what you write on top, on the same left edge as the conversation; under it one row of keys. On the
// left, + for files. On the right the model, dictation, and voice chat, which turns into send as soon as there is
// something to send (voice chat is only for an empty composer). Dictated words come in grey and italic until you
// stop; the microphone key is the only control. In voice chat the composer is the voice: what you say appears in it
// as you say it, and its row holds mute, what the agent is doing, and end.
import AppKit
import PhotosUI
import UniformTypeIdentifiers
import ImageIO
import SwiftUI

/// How far text sits in from the composer's edge; the conversation's text sits the same distance in from the column.
let textInset: CGFloat = 18

/// What is being written in a composer. It is an object, not a value in the view tree, so a keystroke redraws the
/// composer (and the home ring, which pulses with it) and nothing else: every other view only holds the reference.
final class DraftStore: ObservableObject {
    @Published var text = ""

    /// Puts words in the composer for the owner to read and send. What was already being written there is kept:
    /// they go on a line of their own under it.
    func add(_ words: String) {
        // already waiting there (the key was pressed twice): not said twice
        guard !text.contains(words) else { return }
        text = text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? words : text + "\n" + words
    }

    /// for a chat that can only be read: it has no composer, and what is written here is not kept
    static let unused = DraftStore()
}

/// The system's own editor of the text field being typed in. A field that is given the focus selects all it holds,
/// and a key handler only sees the whole text: the caret and the selection are the editor's.
enum FieldEditor {
    /// the editor at work on `text`, in whichever of the app's windows has it
    private static func of(_ text: String) -> NSTextView? {
        NSApp.windows.lazy.compactMap { $0.firstResponder as? NSTextView }.first { $0.string == text }
    }

    /// A draft that was given the focus is all selected, so the next key would replace it: the caret goes to its
    /// end instead. A selection you made yourself (part of the text) is left alone.
    static func caretToEnd(of text: String) {
        guard !text.isEmpty else { return }
        DispatchQueue.main.async {
            guard let editor = of(text) else { return }
            let all = (text as NSString).length
            if editor.selectedRange() == NSRange(location: 0, length: all) {
                editor.setSelectedRange(NSRange(location: all, length: 0))
            }
        }
    }

    /// A new line where the caret is (over what is selected); false when no editor holds `text`.
    static func newLine(in text: String) -> Bool {
        guard let editor = of(text) else { return false }
        editor.insertText("\n", replacementRange: editor.selectedRange())
        return true
    }
}

/// Draw inside the conversation so macOS cannot flip a popover below the window.
struct AttachmentTarget: PreferenceKey {
    struct Target {
        let bounds: Anchor<CGRect>
        let dismiss: () -> Void
        let photos: () -> Void
        let files: () -> Void
    }
    static var defaultValue: Target? { nil }
    static func reduce(value: inout Target?, nextValue: () -> Target?) {
        if let next = nextValue() { value = next }
    }
}

struct AttachmentChoices: View {
    let target: AttachmentTarget.Target
    var body: some View {
        GeometryReader { geo in
            let button = geo[target.bounds]
            Color.clear.contentShape(Rectangle()).onTapGesture(perform: target.dismiss)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                option("Photos", icon: "photo.on.rectangle", action: target.photos)
                option("Files", icon: "folder", action: target.files)
            }
            .buttonStyle(SidebarRow())
            .padding(6).frame(width: 168)
            .background(Violet.ground, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 15, style: .continuous).strokeBorder(Violet.line))
            .shadow(color: .black.opacity(0.14), radius: 14, y: 4)
            .fixedSize()
            .frame(height: max(0, button.minY - 8), alignment: .bottom)
            .offset(x: max(8, min(button.minX, geo.size.width - 176)))
            .onExitCommand(perform: target.dismiss)
            .accessibilityIdentifier("composer.attachment_options")
        }
    }

    private func option(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon).frame(width: 18)
                Text(title)
            }
            .font(Violet.text(14)).foregroundStyle(Violet.ink)
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
            .contentShape(Rectangle())
        }
    }
}

struct Composer: View {
    let state: ConversationState
    var acceptsDraftWhileStarting: Bool = true
    @ObservedObject var draft: DraftStore
    var focused: FocusState<Bool>.Binding
    @ObservedObject var dictation: Dictation
    @ObservedObject var voice: VoiceChat
    @Binding var files: [URL]
    @State private var dropping = false
    @State private var choosing = false
    @State private var photoPicker = false
    @State private var photos: [PhotosPickerItem] = []
    @State private var attachmentError: String?
    @State private var importing = 0
    private var allowsFiles: Bool { !state.readOnly && !voice.on && (state.canCompose || acceptsDraftWhileStarting) }
    let send: () -> Void
    let queue: () -> Void
    let pickModel: (String) -> Void
    let addModel: () -> Void
    let toggleDictation: () -> Void
    /// stops the reply being written; with an empty composer the send key becomes Stop
    var stop: (() -> Void)? = nil
    /// said beside the files added to a message (a chat that reads only what is added to it)
    var fileNote: String? = nil
    /// an earlier chat's page: live voice takes this chat up first, so what is said lands in it
    var takeUp: (() -> Void)? = nil

    private var empty: Bool { draft.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && files.isEmpty }
    private var appleDictating: Bool { dictation.provider == .apple && dictation.listening }

    private var microphoneHelp: String {
        if dictation.processing { return "Cancel Hex transcription (Esc)" }
        if dictation.hexBusy && dictation.starting { return "Cancel Hex recording (Esc)" }
        if dictation.listening { return "Stop dictating" }
        return "Dictate with \(dictation.provider.title). Right-click to choose provider."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if importing > 0 {
                Label("Adding files…", systemImage: "paperclip").font(Violet.text(12))
            }
            if let attachmentError {
                HStack {
                    Text(attachmentError).foregroundStyle(Violet.problemInk)
                    Button("Dismiss") { self.attachmentError = nil }.buttonStyle(.plain)
                }.font(Violet.text(12))
            }
            if !files.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(files, id: \.self) { url in FileChip(url: url) { withAnimation(Violet.spring) { files.removeAll { $0 == url } } } }
                    }
                    .padding(.horizontal, textInset - 8)
                }
                .scrollIndicators(.never)
                .transition(.resolve)
                if let fileNote {
                    Text(fileNote).font(Violet.text(11)).foregroundStyle(Violet.inkSoft)
                        .padding(.horizontal, textInset).transition(.resolve)
                        .accessibilityIdentifier("composer.file_note")
                }
            }
            ZStack(alignment: .topLeading) {
                if voice.on {
                    // on an empty chat, what you say, as you say it (in a conversation it stands in the chat);
                    // while the agent speaks, a click stops it and it listens
                    Text(voiceLine).font(Violet.text(15.5)).italic().foregroundStyle(Violet.inkSoft)
                        .lineLimit(1...4)
                        .frame(maxWidth: .infinity, minHeight: 20, alignment: .leading)
                        .contentTransition(.opacity)
                        .animation(Violet.spring, value: voiceLine)
                        .contentShape(Rectangle())
                        .onTapGesture { voice.interrupt() }
                }
                TextField("", text: $draft.text,
                          prompt: Text(dictation.listening ? "Listening" : "").italic(dictation.listening),
                          axis: .vertical)
                    .textFieldStyle(.plain)
                    .accessibilityLabel("Message")
                    .accessibilityIdentifier("composer.input")
                    .font(Violet.text(15.5))
                    .italic(appleDictating)
                    .foregroundStyle(appleDictating ? Violet.inkSoft : Violet.ink)
                    .lineLimit(1...10)
                    .focused(focused)
                    .onDrop(of: [.fileURL, .image], isTargeted: $dropping, perform: receiveDrop)
                    .disabled((!state.canCompose && !acceptsDraftWhileStarting) || voice.on || voice.joining)
                    .opacity(voice.on ? 0 : 1)
                    // Return sends (or visibly explains why sending is blocked while preserving the draft);
                    // Cmd-Return queues it for when the agent is done; Shift-Return starts a new line.
                    .onKeyPress(.return, phases: .down) { press in
                        if importing > 0 { return .handled }
                        if press.modifiers.contains(.shift) || press.modifiers.contains(.option) {
                            // where the caret is, not at the end
                            if !FieldEditor.newLine(in: draft.text) { draft.text.append("\n") }
                        } else if press.modifiers.contains(.command) {
                            queue()
                        } else {
                            send()
                        }
                        return .handled
                    }
            }
            .padding(.horizontal, textInset - 12)
            .padding(.top, 8)
            .padding(.bottom, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            if dictation.processing {
                Text("Transcribing locally with Hex…")
                    .font(Violet.text(12)).foregroundStyle(Violet.inkSoft)
                    .padding(.horizontal, textInset - 12)
                    .accessibilityIdentifier("composer.hex_transcribing")
            }
            ZStack {
                if voice.on {
                    voiceKeys.transition(.resolve)
                } else {
                    keys.transition(.resolve)
                }
            }
            .animation(Violet.spring, value: voice.on)
        }
        // 12 all round: the round keys sit concentric in the composer's corners (16 + 12 = 28)
        .padding(12)
        .contentShape(Rectangle())
        .onDrop(of: [.fileURL, .image], isTargeted: $dropping, perform: receiveDrop)
        .photosPicker(isPresented: $photoPicker, selection: $photos, matching: .images)
        .onChange(of: photos) { _, selection in
            guard !selection.isEmpty else { return }
            photos = []
            attachmentError = nil
            importing += 1
            Task { @MainActor in
                defer { importing -= 1 }
                for photo in selection {
                    do {
                        guard let data = try await photo.loadTransferable(type: Data.self) else { throw CocoaError(.fileReadUnknown) }
                        add([try await ComposerImport.saveImage(data)])
                    } catch { attachmentError = "A photo could not be added. Try exporting it to Files." }
                }
            }
        }
        .overlay(RoundedRectangle(cornerRadius: Violet.composer, style: .continuous)
            .strokeBorder(Violet.ink.opacity(dropping ? 0.5 : 0), style: StrokeStyle(lineWidth: 1.5, dash: [5, 4])))
        // Esc stops dictation or voice chat
        .onExitCommand {
            if choosing { choosing = false }
            else if dictation.hexBusy { withAnimation(Violet.spring) { dictation.cancel() } }
            else if dictation.listening { withAnimation(Violet.spring) { dictation.stop() } }
            else if voice.on || voice.joining { voice.end() }
        }
        .background(RoundedRectangle(cornerRadius: Violet.composer, style: .continuous).fill(Violet.raised))
        .glass(radius: Violet.composer)
        .shadow(color: .black.opacity(Look.current == .liquid ? 0.04 : 0), radius: 4, y: 3)
        .shadow(color: .black.opacity(Look.current == .liquid ? 0.05 : 0), radius: 12)
        .contentShape(Rectangle())
        .onTapGesture { focused.wrappedValue = true }
        // coming back to a draft (another page and back, Try again): the caret stands at its end, so typing goes
        // on with it
        .onChange(of: focused.wrappedValue) { _, now in if now { FieldEditor.caretToEnd(of: draft.text) } }
        .onAppear { FieldEditor.caretToEnd(of: draft.text) }
        .animation(Violet.spring, value: files)
    }

    // MARK: the row of keys

    private var keys: some View {
        HStack(spacing: 8) {
            Button { choosing.toggle() } label: {
                Image(systemName: "plus").font(.system(size: 14, weight: .medium)).frame(width: 32, height: 32)
            }
            .buttonStyle(RoundKey(dark: false))
            .disabled(!allowsFiles)
            .anchorPreference(key: AttachmentTarget.self, value: .bounds) { bounds in
                guard choosing && allowsFiles else { return nil }
                return .init(bounds: bounds, dismiss: { choosing = false }, photos: {
                    choosing = false
                    DispatchQueue.main.async { photoPicker = true }
                }, files: {
                    choosing = false
                    DispatchQueue.main.async { pickFiles() }
                })
            }
            .onChange(of: choosing) { _, shown in if !shown { focused.wrappedValue = true } }
            .help("Add photos and files")
            .accessibilityIdentifier("composer.attach")
            voiceStatus
            Spacer(minLength: 0)
            ModelPill(models: state.models, choices: state.modelOptions, inChat: !state.items.isEmpty, pick: pickModel, add: addModel)
                .accessibilityIdentifier("composer.model_pill")
            if let thinking = state.thinking { ThinkingKey(thinking: thinking).transition(.opacity).accessibilityIdentifier("composer.thinking_pill") }
            Button(action: toggleDictation) {
                // dictating, the microphone becomes three bars that move with your voice
                if dictation.processing {
                    ProgressView().controlSize(.small).frame(width: 16, height: 16)
                } else if dictation.listening {
                    VoiceBars(level: dictation.level, live: true).transition(.opacity)
                } else {
                    Image(systemName: "mic").transition(.opacity)
                }
            }
            .buttonStyle(MicKey(on: dictation.listening || dictation.processing))
            .disabled((!state.canCompose || voice.joining) && !dictation.hexBusy)
            .help(microphoneHelp)
            .accessibilityLabel(microphoneHelp)
            .accessibilityIdentifier("composer.dictate")
            .contextMenu {
                if dictation.allowsHex {
                    ForEach(Dictation.Provider.allCases, id: \.rawValue) { choice in
                        Button { dictation.chooseProvider(choice) } label: {
                            if choice == dictation.provider {
                                Label(choice.title, systemImage: "checkmark")
                            } else {
                                Text(choice.title)
                            }
                        }
                        .disabled(!dictation.canChooseProvider || voice.joining)
                    }
                }
            }
            // voice chat while the composer is empty; send as soon as there is something to send
            if voice.joining {
                Button { voice.end() } label: {
                    VoiceJoinSpinner()
                }
                .buttonStyle(ActionKey(tone: .live))
                .accessibilityLabel("Connecting to voice chat. Cancel")
                .accessibilityIdentifier("composer.voice.joining")
                .help("Connecting to voice chat… Click to cancel")
            } else if empty && stop == nil && voice.availability != .ready {
                // Keep model, mic, and Send at fixed coordinates even with voice off.
                Image(systemName: "arrow.up").font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Violet.inkFaint)
                    .frame(width: 32, height: 32)
                    .background(Violet.round.fill(Violet.fill))
                    .accessibilityHidden(true)
            } else {
                Button {
                    VoiceChat.log("key: empty=\(empty) stop=\(stop != nil) canCompose=\(state.canCompose) dictating=\(dictation.listening)")
                    if empty, let stop { stop() } else if empty { takeUp?(); voice.start() } else { send() }
                } label: {
                    // voice chat wears the same five bars as dictation; send is an arrow; a reply being written, a square
                    if empty, stop != nil { Image(systemName: "stop.fill").transition(.opacity) }
                    else if empty { VoiceBars().transition(.opacity) } else { Image(systemName: "arrow.up").transition(.opacity) }
                }
                .buttonStyle(ActionKey(tone: empty && stop == nil ? .live : .ink))
                .disabled(importing > 0 || dictation.hexBusy || (empty && stop == nil && (!state.canCompose || dictation.listening)))
                .help(empty ? (stop != nil ? "Stop the reply" : "Voice chat") : "Send (Return) · queue it for after (⌘Return)")
                .accessibilityLabel(empty ? (stop != nil ? "Stop the reply" : "Voice chat") : "Send")
                .accessibilityIdentifier("composer.send")
                .accessibilityValue(empty ? (stop != nil ? "stop" : "voice") : "send")
                .animation(Violet.spring, value: empty)
            }
        }
    }

    @ViewBuilder private var voiceStatus: some View {
        let phase = voice.availability
        if phase != .off && phase != .ready {
            let label = phase.rawValue
            let mark = Group {
                if phase.busy { ProgressView().controlSize(.small) }
                else { Image(systemName: phase == .retry ? "arrow.clockwise" : "info.circle") }
            }.frame(width: 16, height: 16)
            let badge = ViewThatFits(in: .horizontal) {
                HStack(spacing: 6) {
                    mark
                    Text(label).font(Violet.text(12.5).weight(.medium))
                }.fixedSize()
                mark
            }
            .padding(.horizontal, 5)
            .frame(height: 32)
            .foregroundStyle(Violet.inkSoft)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(label)
            if phase.busy {
                badge.help(label).accessibilityIdentifier("composer.voice.progress")
            } else {
                Button {
                    if phase == .retry { MacLiveVoice.prewarm(AppDelegate.shared) }
                    else { ShellRouter.shared.pending = .models }
                } label: { badge }
                .buttonStyle(.plain)
                .accessibilityIdentifier("composer.voice.action")
                .help(phase == .retry ? "Retry voice" : "Open Settings → Models")
            }
        }
    }

    /// voice chat's row: mute on the left and end on the right (what is happening is the line above)
    private var voiceKeys: some View {
        HStack(spacing: 8) {
            Button { voice.toggleMute() } label: {
                Image(systemName: voice.muted ? "mic.slash" : "mic").contentTransition(.symbolEffect(.replace))
            }
            // muted reads at a glance: the key turns red (as ChatGPT marks it)
            .buttonStyle(MuteKey(muted: voice.muted))
            .help(voice.muted ? "Unmute" : "Mute")
            Spacer()
            Button { voice.end() } label: {
                HStack(spacing: 6) { Image(systemName: "xmark").font(.system(size: 10, weight: .bold)); Text("End") }
            }
            .buttonStyle(Pill(kind: .dark, height: 32))
            .help("End voice chat")
        }
    }

    private var voiceLine: String {
        let said = voice.said
        if !said.isEmpty && state.items.isEmpty { return said }
        switch voice.phase {
        case .listening: return voice.muted ? "Muted · unmute to talk" : (said.isEmpty ? "Talk to \(state.agentName)" : "Pause when you’re done")
        case .thinking: return "\(state.agentName) is thinking"
        case .speaking: return "Click to interrupt"
        case .off: return ""
        }
    }

    private func receiveDrop(_ providers: [NSItemProvider]) -> Bool {
        guard allowsFiles else { return false }
        attachmentError = nil
        importing += 1
        Task { @MainActor in
            defer { importing -= 1 }
            for provider in providers {
                do { add([try await ComposerImport.receive(provider)]) }
                catch { attachmentError = "Couldn’t read this item. Try adding it from Files." }
            }
        }
        return !providers.isEmpty
    }

    private func pickFiles() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.prompt = "Add"
        guard panel.runModal() == .OK else { return }
        attachmentError = nil
        add(panel.urls)
    }

    private func add(_ urls: [URL]) {
        for url in urls {
            let file = url.standardizedFileURL
            guard file.isFileURL, (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  FileManager.default.isReadableFile(atPath: file.path) else {
                attachmentError = "Choose a readable file or photo."
                continue
            }
            if !files.contains(file) { files.append(file) }
        }
        focused.wrappedValue = true
    }
}

/// Native progress indicators can disappear on a white live key in dark mode.
private struct VoiceJoinSpinner: View {
    @State private var rotating = false
    var body: some View {
        ZStack {
            Circle().stroke(Violet.onLive.opacity(0.18), lineWidth: 2)
            Circle().trim(from: 0, to: 0.68)
                .stroke(Violet.onLive, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                .rotationEffect(.degrees(rotating ? 270 : -90))
                .onAppear {
                    withAnimation(.linear(duration: 0.8).repeatForever(autoreverses: false)) { rotating = true }
                }
        }
        .frame(width: 16, height: 16)
    }
}

/// The key at the right end: orange for voice (the one solid colour, as ChatGPT gives its voice key one), ink to send.
struct ActionKey: ButtonStyle {
    enum Tone { case live, ink }
    let tone: Tone
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(tone == .live ? Violet.onLive : Violet.onKey)
            .frame(width: 32, height: 32)
            .background(Violet.round.fill(tone == .live ? Violet.live : Violet.key))
            .contentShape(Violet.round)
            .scaleEffect(configuration.isPressed ? 0.92 : 1)
            .animation(Violet.press, value: configuration.isPressed)
            .animation(Violet.spring, value: tone == .live)
    }
}

/// The mute key in voice chat: quiet while it listens, red while muted.
struct MuteKey: ButtonStyle {
    let muted: Bool
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(muted ? Color.white : Violet.inkSoft)
            .frame(width: 32, height: 32)
            .background(Violet.round.fill(muted ? Color(red: 0.878, green: 0.18, blue: 0.165) : Violet.fill))
            .contentShape(Violet.round)
            .scaleEffect(configuration.isPressed ? 0.92 : 1)
            .animation(Violet.press, value: configuration.isPressed)
            .animation(Violet.spring, value: muted)
    }
}

/// The dictate key: quiet at rest; lit in the app's colour while it listens.
struct MicKey: ButtonStyle {
    let on: Bool
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(on ? Violet.onKey : Violet.inkSoft)
            .frame(width: 32, height: 32)
            .background(Violet.round.fill(on ? Violet.key : Violet.fill))
            .contentShape(Violet.round)
            .scaleEffect(configuration.isPressed ? 0.92 : 1)
            .animation(Violet.press, value: configuration.isPressed)
            .animation(Violet.spring, value: on)
    }
}

/// Who answers, in the composer's row: the provider first (Violet on this Mac, ChatGPT, Bro) and, under the chosen
/// one, its models. Quiet at rest (the name, its model softer, as ChatGPT sets it); a tile under the pointer.
struct ModelPill: View {
    /// the providers
    let models: [ModelChoice]
    /// the chosen provider's own models, when it has a choice of them (ChatGPT)
    var choices: ModelOptions? = nil
    /// the chat has messages: changing provider starts a new chat, so the menu asks first
    var inChat = false
    let pick: (String) -> Void
    var add: () -> Void = {}
    @State private var open = false
    /// the chosen provider's models show under it; a tap on it folds them away
    @State private var folded = false

    private var provider: ModelChoice? { models.first(where: \.selected) }

    var body: some View {
        Button { folded = false; open.toggle(); if open { choices?.opened() } } label: {
            HStack(spacing: 5) {
                let name = provider?.name ?? "Violet"
                if let model = choices?.keyLabel {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 5) {
                            Text(name)
                            Text(model).foregroundStyle(Violet.inkSoft)
                        }.fixedSize()
                        Text(ModelDecision.shortKey(name, model)).lineLimit(1).truncationMode(.tail)
                    }
                } else {
                    Text(name).lineLimit(1).fixedSize()
                }
                Image(systemName: "chevron.down").font(.system(size: 8.5, weight: .semibold)).foregroundStyle(Violet.inkSoft)
            }
        }
        .buttonStyle(ComposerQuietKey())
        .disabled(models.isEmpty)
        .help(([provider?.name, choices?.keyLabel].compactMap { $0 } + ["answers"]).joined(separator: " "))
        .popover(isPresented: $open, arrowEdge: .top) {
            ModelMenu(models: models, choices: choices, inChat: inChat, pick: pick, add: add, folded: $folded) { open = false }
        }
    }
}

/// The menu under the model key: the providers, the chosen one's models under it, and Add a model.
struct ModelMenu: View {
    let models: [ModelChoice]
    var choices: ModelOptions?
    var inChat = false
    let pick: (String) -> Void
    var add: () -> Void = {}
    @Binding var folded: Bool
    var close: () -> Void = {}
    /// the provider tapped while a chat is open: it waits for Switch, said under its row
    @State private var confirming: String?

    /// where a provider answers from, shown next to its name
    private static func place(of provider: String) -> String {
        switch provider {
        case "local": return ""
        case "codex", "chatgpt", "bro": return "cloud"
        default: return ""
        }
    }

    var body: some View {
            VStack(alignment: .leading, spacing: 2) {
                Text("Answered by").font(Violet.text(12).weight(.medium)).foregroundStyle(Violet.inkSoft)
                    .padding(.horizontal, 12).padding(.bottom, 6)
                ForEach(models) { m in
                    let hasModels = m.selected && choices != nil
                    Button {
                        if m.selected {
                            // A paired handset may still have its previous assistant: the choice is sent to it again,
                            // without leaving the current chat and without ever being refused.
                            pick(m.id)
                            if hasModels { withAnimation(Violet.spring) { folded.toggle() } } else { close() }
                        } else if inChat {
                            withAnimation(Violet.spring) { confirming = confirming == m.id ? nil : m.id }
                        } else {
                            pick(m.id)
                            close()
                        }
                    } label: {
                        MenuLine(name: m.name, line: m.line, on: m.selected, trail: m.unavailable ? "Unavailable" : Self.place(of: m.id))
                    }
                    .buttonStyle(MenuRow())
                    if confirming == m.id {
                        VStack(alignment: .leading, spacing: 10) {
                            let involvesBro = m.id == "bro" || models.contains { $0.id == "bro" && $0.selected }
                            Text(involvesBro ? "Bro has separate conversation history." : "Switch to \(m.name) for this conversation?")
                                .font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
                                .fixedSize(horizontal: false, vertical: true)
                            HStack(spacing: 8) {
                                Button("Switch") {
                                    confirming = nil
                                    pick(m.id)
                                    close()
                                }
                                .buttonStyle(Pill(height: 30))
                                Button("Cancel") { withAnimation(Violet.spring) { confirming = nil } }
                                    .buttonStyle(ComposerQuietKey())
                            }
                        }
                        .padding(.horizontal, 12).padding(.bottom, 10)
                        .transition(.opacity.combined(with: .move(edge: .top)))
                    }
                    // the chosen provider's models, one step in, opened under it
                    if hasModels, !folded, let choices {
                        ModelChoiceRows(choices: choices, close: close)
                        .padding(.leading, 14)
                        .transition(.opacity.combined(with: .move(edge: .top)))
                    }
                }
                Rectangle().fill(Violet.line).frame(height: 1).padding(.vertical, 6).padding(.horizontal, 8)
                Button {
                    close()
                    add()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "plus").font(.system(size: 11, weight: .semibold))
                        Text("Add a model…")
                        Spacer()
                    }
                    .font(Violet.text(14))
                    .foregroundStyle(Violet.ink)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .contentShape(Rectangle())
                }
                .buttonStyle(MenuRow())
            }
            .padding(10)
            .frame(width: 300)
    }
}

/// The chosen provider's models, what there is to know about them, and when the list was checked.
private struct ModelChoiceRows: View {
    let choices: ModelOptions
    let close: () -> Void
    /// more than this many scroll
    private static let most = 6

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let heading = choices.heading { note(heading) }
            if choices.models.count > Self.most {
                ScrollView { rows }.frame(height: 290)
            } else { rows }
            ForEach(choices.notes, id: \.self) { note($0) }
            if choices.status != nil || choices.refresh != nil {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if let status = choices.status {
                        Text(status).foregroundStyle(Violet.inkFaint).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                    if let refresh = choices.refresh {
                        Button("Refresh models", action: refresh).buttonStyle(.plain).foregroundStyle(Violet.ink).fixedSize()
                            .accessibilityIdentifier("composer.refresh_models")
                    }
                }
                .font(Violet.text(11.5))
                .padding(.horizontal, 12).padding(.vertical, 6)
            }
        }
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(choices.models) { c in
                Button {
                    choices.pick(c.id)
                    close()
                } label: {
                    MenuLine(name: c.name, line: c.line, on: c.selected, small: true, trail: c.unavailable ? "Unavailable" : "")
                        .opacity(c.unavailable ? 0.6 : 1)
                }
                .buttonStyle(MenuRow())
            }
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(Violet.text(11.5)).foregroundStyle(Violet.inkSoft)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 12).padding(.vertical, 4)
    }
}

/// How hard it thinks, as its own key in the composer's row: a gauge whose needle shows the level, and a menu of
/// the levels, each with what it means.
struct ThinkingKey: View {
    let thinking: ThinkingChoice
    @State private var open = false

    /// the needle rises with the level; a level the model does not offer has no place on the gauge
    private var symbol: String {
        guard let step = thinking.needle else { return "exclamationmark.circle" }
        return "gauge.with.dots.needle." + ["0percent", "33percent", "50percent", "67percent", "100percent"][step]
    }
    private var name: String {
        guard let level = thinking.current else { return "Not set" }
        return level.unavailable ? "\(level.name), unavailable" : level.name
    }

    var body: some View {
        Button { open.toggle() } label: {
            Image(systemName: symbol).contentTransition(.symbolEffect(.replace))
        }
        .buttonStyle(RoundKey(dark: false))
        .help("Thinking: \(name)")
        .accessibilityLabel("Thinking, \(name)")
        .popover(isPresented: $open, arrowEdge: .top) {
            ThinkingMenu(thinking: thinking) { open = false }
        }
    }
}

/// The menu under the thinking key: the levels, each with what it means.
struct ThinkingMenu: View {
    let thinking: ThinkingChoice
    var close: () -> Void = {}

    var body: some View {
            VStack(alignment: .leading, spacing: 2) {
                Text("Thinking").font(Violet.text(12).weight(.medium)).foregroundStyle(Violet.inkSoft)
                    .padding(.horizontal, 12).padding(.bottom, 6)
                ForEach(thinking.levels) { level in
                    Button {
                        thinking.pick(level.id)
                        close()
                    } label: {
                        MenuLine(name: level.name, line: level.line, on: level.id == thinking.selected,
                                 trail: level.unavailable ? "Unavailable" : "")
                            .opacity(level.unavailable ? 0.6 : 1)
                    }
                    .buttonStyle(MenuRow())
                }
                Text("More thinking gives better answers to hard questions, and takes longer.")
                    .font(Violet.text(11.5)).foregroundStyle(Violet.inkFaint)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 12).padding(.top, 8)
            }
            .padding(10)
            .frame(width: 290)
    }
}

/// One line of a menu: a name, a softer line under it, and a tick when it is the one chosen.
private struct MenuLine: View {
    let name: String
    let line: String
    let on: Bool
    var small = false
    /// a quiet word beside the name (a provider's "local" or "cloud")
    var trail = ""

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                // the word shares the name's line, so the line under it keeps the row's whole width
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(name).font(Violet.text(small ? 13.5 : 14)).foregroundStyle(Violet.ink)
                    if !trail.isEmpty {
                        Text(trail).font(Violet.text(12)).foregroundStyle(Violet.inkSoft)
                            .lineLimit(1).fixedSize()
                    }
                }
                if !line.isEmpty {
                    Text(line).font(Violet.text(small ? 11.5 : 12)).foregroundStyle(Violet.inkSoft)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, 8)
            Image(systemName: "checkmark").font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Violet.ink).opacity(on ? 1 : 0).padding(.top, small ? 1 : 3)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, small ? 6 : 9)
        .contentShape(Rectangle())
    }
}

/// A key of words with no tile at rest: a quiet label in the composer's row, the grey tile only under the pointer.
struct ComposerQuietKey: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { QuietBody(configuration: configuration) }
    private struct QuietBody: View {
        let configuration: Configuration
        @State private var hover = false
        @Environment(\.isEnabled) private var enabled
        var body: some View {
            configuration.label
                .font(Violet.text(13.5))
                .foregroundStyle(Violet.ink)
                .padding(.horizontal, 11)
                .frame(height: 32)
                .background {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(hover || configuration.isPressed ? Violet.fill : .clear)
                        .animation(Violet.hover, value: hover)
                }
                .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .scaleEffect(configuration.isPressed ? 0.985 : 1)
                .animation(Violet.press, value: configuration.isPressed)
                .opacity(enabled ? 1 : 0.4)
                .geometryGroup()
                .onHover { hover = $0 }
        }
    }
}

private struct FileChip: View {
    let url: URL
    let remove: () -> Void
    var body: some View {
        HStack(spacing: 6) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path)).resizable().frame(width: 16, height: 16)
            Text(url.lastPathComponent).lineLimit(1)
            Button(action: remove) { Image(systemName: "xmark").font(.system(size: 8, weight: .bold)) }
                .buttonStyle(.plain)
                .foregroundStyle(Violet.inkSoft)
        }
        .font(Violet.text(12.5))
        .padding(.horizontal, 10)
        .frame(height: 28)
        .background(Violet.pill.fill(Violet.fill))
    }
}


/// Five bars, the one voice mark of the app: on the voice chat key at rest (a small waveform), and on the dictate key
/// while you dictate, where they follow your voice, the middle most, each with a little life of its own.
struct VoiceBars: View {
    var level: Double = 0
    var live = false
    @Environment(\.accessibilityReduceMotion) private var still
    private static let shape: [Double] = [0.38, 0.7, 1, 0.7, 0.38]

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30, paused: still || !live)) { t in
            let time = t.date.timeIntervalSinceReferenceDate
            HStack(spacing: 2) {
                ForEach(0..<5, id: \.self) { i in
                    let rest = Self.shape[i]
                    let wobble = (still || !live) ? 0 : 0.22 * (sin(time * (6.5 + Double(i) * 1.9) + Double(i) * 1.3) + 1) / 2
                    let reach = live ? min(1, 0.22 + level * 1.5 * rest + wobble * (0.4 + level)) : rest
                    Capsule().frame(width: 2.2, height: 3 + 11 * reach)
                }
            }
            .frame(height: 15)
            .animation(.easeOut(duration: 0.08), value: level)
        }
    }
}

// Finder usually vends file URLs. Photos and screenshot drags may supply only image bytes.
private enum ComposerImport {
    static func receive(_ provider: NSItemProvider) async throws -> URL {
        if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier),
           let data = try? await bytes(provider, UTType.fileURL.identifier),
           let url = URL(dataRepresentation: data, relativeTo: nil), url.isFileURL,
           FileManager.default.isReadableFile(atPath: url.path) { return url }
        guard let type = provider.registeredTypeIdentifiers.first(where: { UTType($0)?.conforms(to: .image) == true })
        else { throw CocoaError(.fileReadUnsupportedScheme) }
        if let data = try? await bytes(provider, type) { return try await saveImage(data) }
        // Providers such as Photos can vend a short-lived file in place of data.
        let image: Data = try await withCheckedThrowingContinuation { continuation in
            provider.loadFileRepresentation(forTypeIdentifier: type) { file, error in
                guard let file else {
                    continuation.resume(throwing: error ?? CocoaError(.fileReadUnknown))
                    return
                }
                continuation.resume(with: Result { try Data(contentsOf: file) })
            }
        }
        return try await saveImage(image)
    }

    private static func bytes(_ provider: NSItemProvider, _ type: String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            provider.loadDataRepresentation(forTypeIdentifier: type) { data, error in
                if let data { continuation.resume(returning: data) }
                else { continuation.resume(throwing: error ?? CocoaError(.fileReadUnknown)) }
            }
        }
    }

    static func saveImage(_ data: Data) async throws -> URL {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let type = CGImageSourceGetType(source), let ext = UTType(type as String)?.preferredFilenameExtension
        else { throw CocoaError(.fileReadCorruptFile) }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("Violet-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let url = folder.appendingPathComponent("Photo").appendingPathExtension(ext)
        try data.write(to: url, options: .atomic)
        return url
    }
}
