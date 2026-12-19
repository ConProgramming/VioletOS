// The latest reply keeps one moving mark above the words. Earlier turns use static dots.
import AppKit
import AVFoundation
import SwiftUI
import UniformTypeIdentifiers

struct AgentScreen: View {
    let state: ConversationState
    let actions: ConversationActions
    /// what is being written: held, not observed, so a keystroke redraws the composer and not the conversation
    let draft: DraftStore
    var newChat: (() -> Void)? = nil
    /// take a mission on: a chat starts with it
    var takeOn: (Mission) -> Void = { _ in }

    var composerFocusRequest = 0
    /// The shell checks that the same chat still owns the shared draft.
    var acceptsHexTranscript: () -> Bool = { true }
    /// the paired phones, for a build's card to say where its app is
    var phones: [PairedPhone] = []
    var requestMissions: ((String, MissionQuery) -> Void)? = nil

    /// what the rows' keys do, as it stands now (the rows hold it and are compared without it)
    @State private var hands = RowHands()
    /// the first item drawn while you read back up a long chat: it stays, so nothing you are reading leaves when a
    /// new item arrives (nil: at the end, where the chat is drawn from its latest page)
    @State private var top: Int?
    /// folds the chat back to its latest page, a moment after you are back at its end
    @State private var folding: DispatchWorkItem?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var space
    @FocusState private var focused: Bool
    @State private var pending: Date?
    private var live: LiveRun? {
        state.live ?? pending.map { LiveRun(detail: "Thinking", started: $0, steps: []) }
    }
    @State private var missionPages: [String: Int] = [:]
    @State private var sendFeedback: String?
    @State private var revealed: String?
    @StateObject private var dictation = Dictation(allowsHex: true)
    /// one voice chat for the window: a first line said on New chat makes the chat, and the page that shows it is a
    /// new view (`.id(chats.since)`); a voice chat of the view's own would be left behind with the old page
    @ObservedObject private var voice = VoiceChat.shared
    /// the agent's one ring: thinking, speaking and resting are the same ring
    @State private var presence = RingEngine()
    @State private var dictationBase = ""
    /// said in voice chat when nothing could answer: it goes back to the composer
    @State private var handedBack: String?
    @State private var files: [URL] = []
    @Environment(\.ringPlace) private var ringPlace
    /// whether the end of the conversation is in view; when it is not, a key brings it back
    @State private var atEnd = true
    /// the end is in view now, as the scroll view reports it (`atEnd` is also set ahead of that, by the key that
    /// goes there): the chat folds to its latest page only once this is so
    @State private var endInView = true
    /// a page of earlier items is going in above what you read: for that pass what is below it stays where it is
    @State private var growingAbove = false
    @State private var scrollingHistory = false

    private var home: Bool { state.items.isEmpty && !speaking }

    var body: some View {
        GeometryReader { geo in
            ZStack {
                if home {
                    homeView(width: geo.size.width, height: geo.size.height).transition(.opacity)
                } else {
                    threadView(width: geo.size.width).transition(.opacity)
                }
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: home)
        }
        .background(Violet.ground)
        .overlayPreferenceValue(AttachmentTarget.self) { target in
            if let target { AttachmentChoices(target: target) }
        }
        .onAppear {
            focused = true
            voice.send = { actions.send($0) }
            voice.handBack = { handedBack = $0 }
            if PreviewScreen.requested != nil {
                let args = CommandLine.arguments
                if args.contains("--voice") { voice.pretend() }
                if let i = args.firstIndex(of: "--voice-say"), i + 1 < args.count { voice.rehearse(args[i + 1]) }
            }
        }
        .onDisappear {
            if dictation.hexBusy { dictation.cancel() }
        }
        .defaultFocus($focused, true)
        .onChange(of: state.canCompose) { _, ready in
            if ready {
                sendFeedback = nil
                if home && !voice.on {
                    DispatchQueue.main.async { focused = true }
                }
            }
        }
        .onChange(of: composerFocusRequest) { _, _ in
            if dictation.hexBusy { dictation.cancel() }
            focused = true
        }
        .onChange(of: dictation.text) { _, said in
            guard dictation.provider == .apple, dictation.listening || !said.isEmpty else { return }
            draft.text = dictationBase.isEmpty ? said : dictationBase + " " + said
        }
        // each sentence goes to whoever answers when it is said
        .onChange(of: voice.phase) { _, now in if now == .listening { voice.send = { actions.send($0) } } }
        .onChange(of: handedBack) { _, said in
            guard let said else { return }
            handedBack = nil
            draft.text = draft.text.isEmpty ? said : draft.text + " " + said
            withAnimation(Violet.spring) { sendFeedback = refusal }
        }
        .onChange(of: state.failures) { _, _ in pending = nil; voice.unanswered() }
        .onChange(of: state.live) { _, run in if run != nil { pending = nil } }
        .onChange(of: state.streaming) { _, stream in if stream != nil { pending = nil } }
        .task(id: pending) {
            guard let sent = pending else { return }
            try? await Task.sleep(for: .seconds(45))
            if !Task.isCancelled, sent == pending {
                pending = nil
                sendFeedback = "Still waiting for the agent. Check the connection in Models."
            }
        }
        // in voice chat, the agent's reply is spoken (its words, not its id)
        .onChange(of: lastReply?.id) { _, _ in
            pending = nil
            if let reply = lastReply, voice.phase == .thinking { voice.reply(reply.text) }
        }
    }

    private var lastReply: (id: String, text: String)? {
        for item in state.items.reversed() {
            if case .message(let user, let text, _, _) = item.kind, !user { return (item.id, text) }
        }
        return nil
    }

    // MARK: home

    /// A narrow column gives its margins to the composer, whose key names the model.
    private static func composerMargin(_ width: CGFloat) -> CGFloat { width < 500 ? 20 : 60 }

    private func homeView(width: CGFloat, height: CGFloat) -> some View {
        let side = Self.composerMargin(width)
        let contentWidth = max(0, min(width, Violet.column + 2 * side) - 2 * side)
        let greetingSize: CGFloat = contentWidth >= 460 ? 42 : contentWidth >= 375 ? 34 : contentWidth >= 310 ? 28 : 23
        return VStack(spacing: 0) {
            Spacer().frame(height: max(60, height * 0.15))
            Group {
                VStack(spacing: 6) {
                    HomeRing(draft: draft, voiceMode: voice.on ? ringMode : nil,
                             listening: dictation.listening || !state.heard.isEmpty,
                             pulse: state.heard.count + voice.spoken,
                             level: voice.on && voice.phase == .listening ? voice.level : (dictation.listening ? dictation.level : nil),
                             engine: presence)
                        .frame(width: 112, height: 112)
                    // O(1) width breakpoint instead of ViewThatFits re-measuring 4 font sizes on every glide frame
                    Text("What should we build?")
                        .font(Violet.display(greetingSize))
                        .tracking(-greetingSize * 0.01)
                        .foregroundStyle(Violet.ink)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
                .padding(.bottom, 26)
            }
            composer
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { chatSuggestions }.fixedSize()
                VStack(spacing: 8) { chatSuggestions }
            }
            .padding(.top, 16)
            if let feedback = sendFeedback {
                Text(feedback)
                    .font(Violet.text(13).weight(.medium))
                    .foregroundStyle(Violet.ink)
                    .multilineTextAlignment(.center)
                    .padding(.top, 14)
                    .transition(.resolve)
            } else if let line = state.canCompose ? state.notice : state.composeHint, !line.isEmpty {
                Text(line).font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
                    .multilineTextAlignment(.center).padding(.top, 18)
            } else if let who = state.answeredBy {
                // no phone: who answers here, by name, when nothing else is to be said
                Text(who).font(Violet.text(12.5)).foregroundStyle(Violet.inkFaint)
                    .multilineTextAlignment(.center).padding(.top, 18)
                    .accessibilityIdentifier("chat.answered_by")
            }
            if let fix = actions.fix {
                Button(fix.label, action: fix.run).buttonStyle(Pill(kind: .dark, height: 34)).padding(.top, 10)
            }
            if let trouble = voice.problem ?? dictation.problem {
                Text(trouble).font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft).padding(.top, 12).transition(.resolve)
            }
            Spacer()
        }
        .padding(.horizontal, side)
        .frame(maxWidth: Violet.column + 2 * side)
        .frame(maxWidth: .infinity)
    }

    @ViewBuilder private var chatSuggestions: some View {
        ForEach(MissionStarterKind.allCases) { kind in
            Button {
                requestMissions?(kind.title, MissionQuery(rawValue: kind.rawValue) ?? .all)
            } label: {
                Label(kind.title, systemImage: kind.icon).font(Violet.text(13.5))
            }
            .buttonStyle(Pill(height: 36))
            .disabled(state.readOnly || voice.on || requestMissions == nil)
        }
    }

    // MARK: thread

    private var speaking: Bool { live != nil || state.streaming != nil }

    /// where the ring stands: over the composer in voice chat, with the agent at work, else with its latest reply
    private var ringAt: String? {
        if voice.on { return "voice" }
        if speaking { return "presence" }
        for item in state.items.reversed() {
            if case .message(let user, _, _, _) = item.kind, !user { return item.id }
        }
        return nil
    }

    private var ringMode: RingEngine.Mode {
        if let text = state.streaming { return text.isEmpty ? .load : .speak }
        if let live { return live.detail.lowercased().hasPrefix("loading") ? .load : .think }
        // while an app is being built the ring keeps working, its comet going round
        if building { return .build }
        switch voice.phase {
        case .listening: return .listen
        case .thinking: return .think
        case .speaking: return .speak
        case .off: return .idle
        }
    }

    private static func atBottom(_ geometry: ScrollGeometry) -> Bool {
        geometry.contentOffset.y + geometry.containerSize.height >= geometry.contentSize.height - 36
    }

    private func threadView(width: CGFloat) -> some View {
        // worked out once for this pass, not again for every row
        let ringAt = state.readOnly ? nil : self.ringAt
        let lastID = state.items.last?.id
        let hands = current(self.hands)
        let markName = ringPlace == .named ? state.agentName : nil
        // a plan moves with the turn it was made in: one that a later message of yours followed is at rest
        let lastAsk = state.items.last(where: { Self.isUserMessage($0) })?.at
        // a long chat is drawn from its latest items; the earlier ones come when asked for (or when a chapter is)
        let first = ChatWindow.first(held: top, count: state.items.count)
        return ScrollViewReader { proxy in
            let _ = hands.end = { withAnimation(Violet.glide) { proxy.scrollTo("end", anchor: .bottom) } }
            VStack(spacing: 0) {
                // a mission's card stays at the top, under the bar, while the conversation scrolls under it
                if let mission = state.mission {
                    let hasPlan = state.items.contains { item in
                        if case .plan = item.kind { return true }
                        return false
                    }
                    MissionBanner(mission: mission, planning: live != nil || state.streaming != nil,
                                  hasPlan: hasPlan, builds: state.items.compactMap {
                                      if case .build(let b) = $0.kind { return b }
                                      return nil
                                  }, putAway: state.putAway)
                    .padding(.top, 58)
                    .padding(.bottom, 4)
                    .frame(maxWidth: Violet.column)
                    .padding(.horizontal, Self.composerMargin(width))
                    .frame(maxWidth: .infinity)
                    .zIndex(1)
                    // under the card the conversation dissolves: a progressive blur that fades out downwards
                    .overlay(alignment: .bottom) {
                        // the ground itself, fading out: no material, so nothing lighter than the page shows (studio: no glass)
                        LinearGradient(stops: [.init(color: Violet.ground, location: 0), .init(color: Violet.ground.opacity(0), location: 1)],
                                       startPoint: .top, endPoint: .bottom)
                        .frame(height: 28)
                        .offset(y: 28)
                        .allowsHitTesting(false)
                    }
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        if first > 0 {
                            Button("Show earlier") { showEarlier(above: state.items[first].id, proxy) }
                                .buttonStyle(Pill())
                                .frame(maxWidth: .infinity)
                                .help("Earlier messages of this chat")
                                .accessibilityIdentifier("chat.earlier")
                        }
                        ForEach(state.items[first...], id: \.id) { item in
                            // a row whose item and place did not change is not made again (a long chat has hundreds)
                            ItemRow(item: item, anchor: ringAt == item.id, hidden: state.discreet && revealed != item.id,
                                    canRetry: !state.readOnly && item.id == lastID, markName: markName,
                                    plan: plan(of: item, lastAsk: lastAsk), browsing: missionPages[item.id],
                                    device: device(of: item), canBuild: actions.build != nil, hands: hands)
                                .equatable()
                                // each item moves as one when the ones above it grow (its words never travel apart)
                                .geometryGroup()
                                .id(item.id)
                        }
                        if speaking {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(alignment: .center, spacing: 7) {
                                    if !voice.on { replyMark(current: true) }
                                    ThinkingLine(run: live, writing: state.streaming?.isEmpty == false)
                                }
                                .frame(height: 28)
                                .accessibilityIdentifier("chat.presence")
                                PresenceRow(live: live, streaming: state.streaming)
                            }
                            .transition(.identity)
                        }
                        if !state.heard.isEmpty && !state.discreet {
                            HeardRow(text: state.heard).transition(.resolve)
                        }
                        // in voice chat, what you are saying stands in the chat as you say it, and lifts into your
                        // message when you pause
                        if voice.phase == .listening && !saying.isEmpty {
                            SayingRow(text: saying).transition(.resolve)
                        }
                        Color.clear.frame(height: 4).id("end")
                    }
                    .padding(.top, state.mission == nil ? 60 : 22)
                    .padding(.bottom, 24)
                    .frame(maxWidth: Violet.column)
                    // Align the conversation and composer even with Preview open.
                    .padding(.horizontal, Self.composerMargin(width))
                    .frame(maxWidth: .infinity)
                }
                .scrollIndicators(.never)
                .accessibilityIdentifier("chat.history")
                // new words keep the end in view without a jump
                .defaultScrollAnchor(atEnd || growingAbove ? .bottom : .top, for: .sizeChanges)
                // a chat that is already long when it is first drawn opens at its latest words
                .defaultScrollAnchor(.bottom, for: .initialOffset)
                .modifier(SoftEdges())
                // Resizing Preview and incoming output change the geometry too. Only a
                // reader scrolling away should disengage following the current turn.
                .onScrollPhaseChange { _, phase, context in
                    if scrollingHistory && phase == .idle { atEnd = Self.atBottom(context.geometry) }
                    scrollingHistory = phase == .interacting || phase == .decelerating || phase == .tracking
                }
                .onScrollGeometryChange(for: Bool.self) { Self.atBottom($0) } action: { _, end in
                    endInView = end
                    if scrollingHistory || end { atEnd = end }
                    else if atEnd { proxy.scrollTo("end", anchor: .bottom) }
                    // (the key set `atEnd` when it was clicked: the fold waits for the glide to arrive)
                    if end && atEnd { hold(away: false) }
                }
                // scrolled up: one key over the bar that brings you back to the latest. While the agent is at work it
                // carries the ring at work; when it is done the ring gives way to an arrow.
                .overlay(alignment: .bottom) {
                    if !atEnd {
                        BackToLatestKey(working: agentWorking) {
                            atEnd = true
                            withAnimation(Violet.glide) { proxy.scrollTo("end", anchor: .bottom) }
                        }
                            .padding(.bottom, 12)
                            .transition(.scale(scale: 0.7).combined(with: .opacity))
                    }
                }
                // the chat follows new words only while you are at the end: scrolled up to read, it stays where you
                // are (the key above says there is more); your own message always brings you down to it
                // A single unanimated follow. A stream changing words within an existing
                // line never needs to invalidate the scroll position.
                .onChange(of: state.items.last?.id) { _, _ in
                    if Self.isUserMessage(state.items.last) { atEnd = true }
                    if atEnd { proxy.scrollTo("end", anchor: .bottom) }
                }
                // away from the end what is drawn stays drawn; back at it the chat folds to its latest page again
                .onChange(of: atEnd) { _, end in hold(away: !end) }
                .onChange(of: state.items.count) { was, now in
                    // (a chat that arrives whole, not item by item, is another chat: nothing of the last one is held,
                    // and it opens at its latest words once it is laid out)
                    guard abs(now - was) >= ChatWindow.step else { return }
                    if top != nil { top = atEnd ? nil : ChatWindow.start(count: now, pages: 1) }
                    if atEnd { DispatchQueue.main.async { proxy.scrollTo("end", anchor: .bottom) } }
                }
                .onChange(of: saying) { _, _ in if atEnd { proxy.scrollTo("end", anchor: .bottom) } }
                .onChange(of: speaking) { _, active in
                    if active && atEnd { proxy.scrollTo("end", anchor: .bottom) }
                }
                .onAppear { proxy.scrollTo("end", anchor: .bottom) }
                VStack(spacing: 10) {
                    // in voice chat the ring comes down from the reply and sits over the composer, the face of the talk
                    if voice.on {
                        // it grows where it stands (Codex's orb: from 12% on a spring), it does not fly in
                        AgentRing(mode: ringMode, pulse: (state.streaming?.count ?? 0) + voice.spoken,
                                  level: voice.phase == .listening ? voice.level : nil, engine: presence)
                            .frame(width: 112, height: 112)
                            .frame(maxWidth: .infinity)
                            .transition(.scale(scale: 0.12).combined(with: .opacity)
                                .animation(.spring(response: 0.48, dampingFraction: 0.65)))
                    }
                    if state.readOnly {
                        HStack(spacing: 10) {
                            Text("An earlier chat.").font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                            Spacer()
                            if let newChat { Button("New chat", action: newChat).buttonStyle(Pill(kind: .dark)) }
                        }
                        .padding(.horizontal, textInset)
                        .frame(height: 52)
                    } else {
                        // what waits in line sits on top of the composer, joined to it
                        VStack(spacing: 0) {
                            if !state.queued.isEmpty {
                                QueueTray(queued: state.queued, sendNow: actions.sendNow, remove: actions.removeQueued)
                                    .padding(.horizontal, 14)
                                    .transition(.move(edge: .bottom).combined(with: .opacity))
                            }
                            composer.zIndex(1)
                        }
                    }
                    if let notice = sendFeedback ?? state.notice ?? voice.problem ?? dictation.problem {
                        Text(notice).font(Violet.text(12)).foregroundStyle(sendFeedback != nil ? Violet.ink : Violet.inkSoft).transition(.resolve)
                    } else if let who = state.answeredBy, !state.readOnly {
                        // no phone: who answers here, by name, when nothing else is to be said
                        Text(who).font(Violet.text(12)).foregroundStyle(Violet.inkFaint)
                            .accessibilityIdentifier("chat.answered_by")
                    }
                }
                .animation(Violet.lift, value: state.queued)
                .animation(Violet.glide, value: voice.on)
                .padding(.bottom, 18)
                .frame(maxWidth: Violet.column)
                .padding(.horizontal, Self.composerMargin(width))
                .frame(maxWidth: .infinity)
            }
            // the chapters of the chat: a line for each thing you asked; hover to read them, click to go there
            .overlay(alignment: .trailing) {
                // (one from before what is drawn is drawn first, with all that came after it)
                ChapterRail(chapters: chapters) { id in
                    atEnd = false
                    jump(to: id, proxy)
                }
                .equatable()
                .padding(.trailing, 14)
            }
        }
    }

    /// an app being built now
    private var building: Bool {
        state.items.contains { item in
            if case .build(let b) = item.kind { return b.status == .running || b.status == .queued }
            return false
        }
    }

    /// your messages, the chapters of the chat, each with how its answer began
    private var chapters: [ChapterRail.Chapter] {
        var out: [ChapterRail.Chapter] = []
        // from the end, so each message is looked at once: the reply to an ask is the agent's first words after it
        var reply = ""
        for item in state.items.reversed() {
            guard case .message(let user, let text, _, _) = item.kind else { continue }
            if user { out.append(.init(id: item.id, ask: text, reply: reply)) } else { reply = text }
        }
        return out.reversed()
    }

    /// Draws a page more of the chat above what is drawn. What was at the top stays where it is: the earlier items
    /// come in above it, to scroll up into.
    private func showEarlier(above id: String, _ proxy: ScrollViewProxy) {
        folding?.cancel()
        growingAbove = true
        top = ChatWindow.earlier(than: ChatWindow.first(held: top, count: state.items.count))
        // (a little down from the top edge, where it stood under the key)
        DispatchQueue.main.async {
            proxy.scrollTo(id, anchor: UnitPoint(x: 0.5, y: 0.17))
            growingAbove = false
        }
    }

    /// Goes to one of your messages. One from before what is drawn is drawn first, with all that came after it.
    private func jump(to id: String, _ proxy: ScrollViewProxy) {
        let go = {
            withAnimation(Violet.glide) { proxy.scrollTo(id, anchor: .top) }
            growingAbove = false
        }
        guard let i = state.items.firstIndex(where: { $0.id == id }),
              i < ChatWindow.first(held: top, count: state.items.count) else { return go() }
        folding?.cancel()
        growingAbove = true
        top = ChatWindow.start(count: state.items.count, pages: ChatWindow.pages(toShow: i, count: state.items.count))
        // (its row exists after this pass)
        DispatchQueue.main.async(execute: go)
    }

    /// Scrolled away from the end: what is drawn stays drawn, however many items arrive. Back at the end: the chat
    /// folds to its latest page again (a moment after the end is in view, when the scroll has come to rest), so a
    /// chat read once from its start is not laid out whole for every word after. On the way there (the key that
    /// goes to the latest was clicked and the chat is still gliding) nothing is taken away under the glide.
    private func hold(away: Bool) {
        folding?.cancel()
        folding = nil
        if away {
            if top == nil { top = ChatWindow.start(count: state.items.count, pages: 1) }
        } else if top != nil, endInView {
            let fold = DispatchWorkItem { if atEnd && endInView { top = nil } }
            folding = fold
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: fold)
        }
    }

    /// the phone a build's card is about
    private func device(of item: ConversationItem) -> PairedPhone? {
        guard case .build(let build) = item.kind, let key = build.deviceID else { return nil }
        return phones.first { $0.key == key }
    }

    /// The rows' keys, pointed at what this pass has: the actions, the reply mark and the composer as they are now.
    private func current(_ hands: RowHands) -> RowHands {
        hands.actions = actions
        hands.mark = { AnyView(replyMark(current: $0)) }
        hands.reveal = { id in withAnimation(Violet.spring) { revealed = id } }
        hands.tryAgain = { tryAgain() }
        hands.keep = { draft.text = $0 }
        hands.takeOn = takeOn
        hands.focusDraft = { focused = true }
        hands.browse = { id, page in missionPages[id] = page }
        return hands
    }

    /// what you are saying in voice chat, before it is sent
    private var saying: String { voice.on ? voice.said.trimmingCharacters(in: .whitespaces) : "" }

    private func replyMark(current: Bool) -> some View {
        ReplyMark(current: current, mode: ringMode, pulse: (state.streaming?.count ?? 0) + voice.spoken,
                  engine: presence, name: ringPlace == .named ? state.agentName : nil)
    }

    static func isAgentMessage(_ item: ConversationItem?) -> Bool {
        if case .message(let user, _, _, _)? = item?.kind { return !user }
        return false
    }

    static func isUserMessage(_ item: ConversationItem?) -> Bool {
        if case .message(let user, _, _, _)? = item?.kind { return user }
        return false
    }

    /// the agent is thinking, answering or building: the key back to the latest carries the ring at work
    private var agentWorking: Bool { speaking || building }

    /// A plan's steps as its card shows them. A plan can also be advice only: it advances only on events from its
    /// own turn.
    private func plan(of item: ConversationItem, lastAsk: Date?) -> [PlanStep]? {
        guard case .plan(let steps) = item.kind else { return nil }
        let run = (lastAsk.map { $0 > item.at } ?? false) ? nil : live
        let current = run.flatMap { AgentActivity.phase($0.detail) }
        var past = Set((run?.steps ?? []).compactMap(AgentActivity.phase))
        if let current { past.remove(current) }
        let active = current.flatMap { phase in steps.firstIndex { AgentActivity.phase($0) == phase } }
        return steps.enumerated().map { i, text in
            let done = AgentActivity.phase(text).map { past.contains($0) } ?? false
            return PlanStep(id: i, text: AgentActivity.summary(text, fallback: "Work on this step"),
                            state: i == active ? .now : done ? .done : .next)
        }
    }

    // MARK: composer

    private var composer: some View {
        Composer(state: state, acceptsDraftWhileStarting: !state.readOnly, draft: draft, focused: $focused, dictation: dictation, voice: voice, files: $files,
                 send: send, queue: queueIt, pickModel: actions.pickModel, addModel: actions.addModel, toggleDictation: {
                     withAnimation(Violet.spring) {
                         if dictation.hexBusy && !dictation.listening {
                             dictation.cancel()
                         } else if dictation.listening {
                             dictation.stop()
                         } else {
                             dictationBase = draft.text.trimmingCharacters(in: .whitespaces)
                             let currentDraft = draft
                             let stillCurrent = acceptsHexTranscript
                             dictation.start { said in
                                 guard stillCurrent() else { return }
                                 let current = currentDraft.text
                                 let separator = current.last.map { $0.isWhitespace ? "" : " " } ?? ""
                                 currentDraft.text = current + separator + said
                             }
                         }
                     }
                 }, stop: actions.stop, fileNote: actions.attach == nil ? nil : ChatLock.hint, takeUp: actions.takeUp)
            .matchedGeometryEffect(id: "composer", in: space)
    }

    /// the latest reply, which can be tried again
    private var lastReplyID: String? {
        state.items.last { Self.isAgentMessage($0) }?.id
    }

    /// Asks again what you last asked.
    private func tryAgain() {
        for item in state.items.reversed() {
            if case .message(let user, let text, _, _) = item.kind, user {
                if let mission = state.mission, mission.kind != .apps, text == mission.request, let start = actions.startSystemMission {
                    if !start(mission) { sendFeedback = refusal }
                    return
                }
                if !sendNow(text, images: actions.retryImages(item.id)) { withAnimation(Violet.spring) { sendFeedback = refusal } }
                return
            }
        }
    }

    private func images(in files: [URL]) -> [String] {
        files.compactMap { url in
            guard let type = try? url.resourceValues(forKeys: [.contentTypeKey]).contentType,
                  type.conforms(to: .image) else { return nil }
            return url.path
        }
    }

    private func sendNow(_ text: String, images: [String] = []) -> Bool {
        let accepted = images.isEmpty ? actions.send(text) : actions.sendImages?(text, images) ?? actions.send(text)
        guard accepted else { return false }
        sendFeedback = nil
        if !speaking { pending = Date() }
        return true
    }

    private func send() {
        let previous = state.items.last.flatMap { MissionPage(id: $0.id) }
        if requestMissions != nil, files.isEmpty, !state.readOnly,
           let selected = MissionCatalog.shared.selection(draft.text, after: previous, browsing: state.items.last.flatMap { missionPages[$0.id] }) {
            draft.text = ""
            sendFeedback = nil
            takeOn(selected)
            return
        }
        if let requestMissions, files.isEmpty, !state.readOnly,
           let category = MissionQuery.parse(draft.text, following: previous?.category) {
            requestMissions(draft.text.trimmingCharacters(in: .whitespacesAndNewlines), category)
            draft.text = ""
            sendFeedback = nil
            return
        }
        // "Share X to the store" for an app built here: the question before it is made public, not a message
        if files.isEmpty, !state.readOnly, GitHubShares.shared.takes(draft.text, items: state.items) { draft.text = ""; return }
        deliver { sendNow($0, images: images(in: $1)) }
    }
    private func queueIt() {
        deliver { text, sent in
            let images = images(in: sent)
            if !images.isEmpty, let queueImages = actions.queueImages { queueImages(text, images) }
            else { actions.queue(text) }
            return true
        }
    }

    /// why a message did not go: what the chat says now, after refusing it (what is drawn here is from before)
    private var refusal: String {
        SendRefusal.says(fresh: actions.whyNot(), notice: state.notice, canCompose: state.canCompose, hint: state.composeHint)
    }

    /// `go`: the words and the files as they are sent; false when the message could not go after all, so it stays
    /// in the composer.
    private func deliver(_ go: (String, [URL]) -> Bool) {
        guard !dictation.hexBusy else { return }
        var decision = ChatSendRouter.decide(draft: draft.text, filePaths: files.map(\.path),
                                             canCompose: state.canCompose, composeHint: state.composeHint)
        // a chat that reads only its own folder is sent copies there, and the message names the copies
        var sent = files, copied = false
        if case .send = decision, !files.isEmpty, let attach = actions.attach, let made = attach(files) {
            switch made {
            case .failure(let why):
                withAnimation(Violet.spring) { sendFeedback = why.sentence }
                return
            case .success(let copies):
                (sent, copied) = (copies, true)
                decision = ChatSendRouter.decide(draft: draft.text, filePaths: copies.map(\.path), added: true,
                                                 canCompose: state.canCompose, composeHint: state.composeHint)
            }
        }
        switch decision {
        case .ignoreEmpty:
            return
        case .blocked(let reason, _):
            // Preserve the user's draft and visibly explain what is needed.
            withAnimation(Violet.spring) { sendFeedback = reason }
        case .send(let text):
            sendFeedback = nil
            if dictation.listening { dictation.stop() }
            let kept = (draft.text, files)
            withAnimation(Violet.lift) { draft.text = ""; files = [] }
            dictationBase = ""
            if !go(text, sent) {
                if copied { actions.discard(sent) }
                (draft.text, files) = kept
                withAnimation(Violet.spring) { sendFeedback = refusal }
            }
        }
    }
}

/// What the rows' keys do. The conversation points it at its newest actions each time it is drawn; a row holds this
/// one object and is compared without it, so a row that was not made again still acts on what is there now.
private final class RowHands {
    var actions = ConversationActions()
    /// the mark over a reply: the agent's ring on the latest one, still dots on the earlier ones
    var mark: (Bool) -> AnyView = { _ in AnyView(EmptyView()) }
    var reveal: (String) -> Void = { _ in }
    var tryAgain: () -> Void = {}
    /// words that could not go stay in the composer
    var keep: (String) -> Void = { _ in }
    /// goes to the latest
    var end: () -> Void = {}
    /// takes on a mission chosen from a page of them
    var takeOn: (Mission) -> Void = { _ in }
    var focusDraft: () -> Void = {}
    /// the page of mission choices a row is on
    var browse: (String, Int?) -> Void = { _, _ in }
}

/// One item of the conversation. It is compared by what it shows, so when the conversation is drawn again (a word of
/// a reply arriving, a build's step) only the rows that changed are made again. The row the ring stands with is
/// always made again: the ring is the conversation's own.
private struct ItemRow: View, Equatable {
    let item: ConversationItem
    let anchor: Bool
    /// hidden on this Mac until revealed
    let hidden: Bool
    /// the latest reply of a chat that can be written in: it can be asked again
    let canRetry: Bool
    /// the agent's name beside the mark, when the look names it
    let markName: String?
    /// a plan's steps, as far as its turn has come
    let plan: [PlanStep]?
    /// the page of mission choices it is on
    let browsing: Int?
    /// the phone a build is for
    let device: PairedPhone?
    /// a phone (or the emulator) can build what is proposed
    let canBuild: Bool
    let hands: RowHands

    static func == (a: Self, b: Self) -> Bool {
        !a.anchor && !b.anchor && a.item == b.item && a.hidden == b.hidden && a.canRetry == b.canRetry
            && a.markName == b.markName && a.plan == b.plan && a.browsing == b.browsing && a.device == b.device
            && a.canBuild == b.canBuild
    }

    private func turn<C: View>(@ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            hands.mark(anchor)
            content()
        }
    }

    var body: some View {
        let id = item.id
        switch item.kind {
        case .message(let user, let text, let url, let label):
            if hidden {
                HiddenRow(user: user) { hands.reveal(id) }
            } else if user {
                YourMessage(text: text).transition(.lift)
            } else if let result = MissionPage(id: id) {
                turn {
                    MissionChoices(result: result, send: { hands.takeOn($0) }, focusDraft: { hands.focusDraft() },
                                   browsing: Binding(get: { browsing }, set: { hands.browse(id, $0) }))
                        .padding(.horizontal, textInset)
                }
            } else {
                turn {
                    AgentMessage(text: text, linkURL: url, linkLabel: label, id: id,
                                 retry: canRetry ? { hands.tryAgain() } : nil)
                }
                // the streamed words become this message in place
                .transition(.identity)
            }
        case .run(let seconds, let steps, let stopped):
            WorkedRow(seconds: seconds, steps: steps, stopped: stopped).padding(.leading, textInset).transition(.resolve)
        case .build(let build):
            BuildRow(id: id, build: build, device: device,
                     stop: { hands.actions.stopBuild(id) },
                     retry: { _ = hands.actions.retryBuild(id) },
                     placeKey: { hands.actions.placeKey(id, $0) },
                     share: { GitHubShares.shared.ask(build) },
                     open: build.appName.map { name in { hands.actions.openApp(name, build.deviceID) } },
                     change: { hands.focusDraft() })
                .padding(.leading, textInset)
                .transition(.opacity)
        case .plan:
            PlanCard(steps: plan ?? [], title: "Plan")
                .padding(.horizontal, textInset)
                .transition(.opacity)
        case .proposal(let title, let brief):
            ProposalCard(title: title, brief: brief, build: canBuild ? { hands.actions.build?($0, $1) } : nil,
                         pair: { hands.actions.pair() }, ask: { if !hands.actions.send($0) { hands.keep($0) } })
                .padding(.leading, textInset)
                .transition(.resolve)
        case .approval(let approval):
            ApprovalCard(approval: approval,
                         once: { hands.actions.approve(id, false) },
                         always: { hands.actions.approve(id, true) },
                         deny: { hands.actions.deny(id) })
                .transition(.lift)
        }
    }
}

/// The ring on home. It watches the draft itself, so a keystroke redraws this and the composer and nothing else.
/// It listens for dictation and voice; typed words are a pulse each, and it leans in for about a second after the
/// last one, then rests (a draft left standing does not keep it drawing at full rate).
private struct HomeRing: View {
    @ObservedObject var draft: DraftStore
    /// in voice chat, what the conversation's ring is doing
    let voiceMode: RingEngine.Mode?
    /// dictating, or the phone is hearing you
    let listening: Bool
    let pulse: Int
    let level: Double?
    let engine: RingEngine
    @State private var typing = false
    @State private var rest: Task<Void, Never>?

    var body: some View {
        AgentRing(mode: voiceMode ?? (listening || typing ? .listen : .idle),
                  pulse: draft.text.count + pulse, level: level, engine: engine, keepMoving: true)
            .onChange(of: draft.text) { _, text in
                rest?.cancel()
                // cleared (sent, or a new chat): nothing is being typed
                guard !text.isEmpty else { typing = false; return }
                typing = true
                rest = Task {
                    try? await Task.sleep(for: .seconds(1))
                    if !Task.isCancelled { typing = false }
                }
            }
            .onDisappear { rest?.cancel() }
    }
}

/// The agent at work: what it is doing, or the reply as it is written, on the text edge.
private struct PresenceRow: View {
    let live: LiveRun?
    let streaming: String?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private func events(_ run: LiveRun) -> [PlanStep] {
        run.plan.enumerated().map { i, item in
            let state: PlanState = item.status == .completed ? .done : item.status == .inProgress ? .now : .next
            let text = AgentActivity.technical(item.step) ? AgentActivity.summary(item.step, fallback: "Working on this step") : item.step
            return PlanStep(id: i, text: text, state: state)
        }
    }

    var body: some View {
        if live?.plan.isEmpty == false || streaming?.isEmpty == false {
            VStack(alignment: .leading, spacing: 10) {
                if let live, !live.plan.isEmpty {
                    PlanCard(steps: events(live), title: "Plan")
                        .transition(.opacity)
                }
                if let streaming, !streaming.isEmpty {
                    ReplyText(text: streaming)
                    // Reserve the same space as the finished message's action strip.
                    Color.clear.frame(height: 26)
                }
            }
            .padding(.leading, textInset)
            .padding(.trailing, 24)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: live?.plan.isEmpty == false)
        }
    }
}

// MARK: words

private struct YourMessage: View {
    let text: String
    var body: some View {
        HStack(spacing: 0) {
            Spacer(minLength: 120)
            Text(text)
                .font(Violet.text(15))
                .foregroundStyle(Violet.ink)
                .lineSpacing(3)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 15)
                .padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: Violet.bubble, style: .continuous).fill(Violet.fill))
        }
    }
}

private struct AgentMessage: View {
    let text: String
    var linkURL: String?
    var linkLabel: String?
    var id: String = ""
    /// for the latest reply: ask again
    var retry: (() -> Void)? = nil
    @State private var hover = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ReplyText(text: text)
            if let linkURL, let url = URL(string: linkURL) {
                Link(destination: url) {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.up.right").font(.system(size: 10, weight: .semibold))
                        Text(linkLabel ?? url.host ?? linkURL)
                    }
                }
                .buttonStyle(Pill())
            }
            // under the latest reply: copy, read aloud, try again
            if retry != nil { ReplyActions(text: text, id: id, retry: retry).transition(.opacity) }
        }
        .padding(.leading, textInset)
        .padding(.trailing, 24)
        .frame(maxWidth: .infinity, alignment: .leading)
        // under an earlier one they come on hover, in the space between messages, so they take no room
        .overlay(alignment: .bottomLeading) {
            if retry == nil {
                ReplyActions(text: text, id: id, retry: nil)
                    .padding(.leading, textInset)
                    .offset(y: 24)
                    .opacity(hover ? 1 : 0)
                    .animation(Violet.hover, value: hover)
            }
        }
        .contentShape(Rectangle())
        .onHover { hover = $0 }
    }
}

/// Copy, read aloud, try again: small quiet keys under a reply (as ChatGPT and Claude keep theirs).
private struct ReplyActions: View {
    let text: String
    let id: String
    let retry: (() -> Void)?
    @ObservedObject private var speaker = Speaker.shared
    @State private var copied = false

    var body: some View {
        HStack(spacing: 2) {
            key(copied ? "checkmark" : "doc.on.doc", copied ? "Copied" : "Copy") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                withAnimation(Violet.spring) { copied = true }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { withAnimation(Violet.spring) { copied = false } }
            }
            key(speaker.speaking == id ? "stop.fill" : "speaker.wave.2", speaker.speaking == id ? "Stop reading" : "Read aloud") {
                speaker.toggle(text, id: id)
            }
            if let retry { key("arrow.counterclockwise", "Try again", retry) }
        }
        .padding(.leading, -7)
    }

    private func key(_ symbol: String, _ help: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 11.5)).contentTransition(.symbolEffect(.replace))
                .frame(width: 26, height: 26)
        }
        .buttonStyle(QuietKey())
        .help(help)
        .accessibilityLabel(help)
    }
}

/// A key with nothing around it at rest: its glyph in faint ink, a fill under the pointer.
private struct QuietKey: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { KeyBody(configuration: configuration) }
    private struct KeyBody: View {
        let configuration: Configuration
        @State private var hover = false
        var body: some View {
            configuration.label
                .foregroundStyle(hover ? Violet.ink : Violet.inkSoft)
                .background(Violet.round.fill(hover ? Violet.fill : .clear))
                .scaleEffect(configuration.isPressed ? 0.92 : 1)
                .animation(Violet.press, value: configuration.isPressed)
                .animation(Violet.hover, value: hover)
                .onHover { hover = $0 }
        }
    }
}

/// Reads a reply aloud with the Mac's voice; one at a time.
final class Speaker: NSObject, ObservableObject, AVSpeechSynthesizerDelegate {
    static let shared = Speaker()
    @Published private(set) var speaking: String?
    private let synth = AVSpeechSynthesizer()
    override init() { super.init(); synth.delegate = self }

    func toggle(_ text: String, id: String) {
        if speaking == id { synth.stopSpeaking(at: .immediate); speaking = nil; return }
        synth.stopSpeaking(at: .immediate)
        speaking = id
        synth.speak(AVSpeechUtterance(string: text))
    }

    func speechSynthesizer(_ s: AVSpeechSynthesizer, didFinish u: AVSpeechUtterance) { DispatchQueue.main.async { self.speaking = nil } }
    func speechSynthesizer(_ s: AVSpeechSynthesizer, didCancel u: AVSpeechUtterance) { DispatchQueue.main.async { self.speaking = nil } }
}

/// Keep glyphs, wrapping and text selection identical when a stream settles.
private struct ReplyText: View {
    let text: String
    var body: some View {
        Text(verbatim: text)
            .font(Violet.text(15.5)).foregroundStyle(Violet.ink).lineSpacing(5)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .transaction { $0.animation = nil }
    }
}

private struct HiddenRow: View {
    let user: Bool
    let reveal: () -> Void
    var body: some View {
        HStack {
            if user { Spacer() }
            Button("Hidden on this Mac · Reveal", action: reveal).buttonStyle(Pill())
            if !user { Spacer() }
        }
    }
}

/// Your words in voice chat while you are still saying them: your message forming, soft and in italics.
private struct SayingRow: View {
    let text: String
    var body: some View {
        HStack {
            Spacer(minLength: 120)
            Text(text).font(Violet.text(15.5)).italic().foregroundStyle(Violet.inkSoft)
                .lineSpacing(3)
                .padding(.horizontal, 16).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: Violet.bubble, style: .continuous).strokeBorder(Violet.edge, lineWidth: 1))
                .animation(Violet.spring, value: text)
        }
        .accessibilityLabel("You are saying: \(text)")
    }
}

private struct HeardRow: View {
    let text: String
    var body: some View {
        HStack(spacing: 8) {
            Spacer(minLength: 120)
            Image(systemName: "waveform").font(.system(size: 11)).foregroundStyle(Violet.inkFaint)
            Text(text).font(Violet.text(15)).foregroundStyle(Violet.inkSoft)
        }
        .accessibilityLabel("Heard on the phone: \(text)")
    }
}

// MARK: work

/// The ring and label share one baseline from the first event until the answer settles.
struct ThinkingLine: View {
    let run: LiveRun?
    let writing: Bool

    var body: some View {
        let title = AgentActivity.header(detail: run?.detail, writing: writing,
                                         planning: run?.plan.isEmpty == false)
        HStack(spacing: 8) {
            Text(title).font(Violet.text(14).weight(.medium)).foregroundStyle(Violet.inkSoft)
                .lineLimit(1).layoutPriority(1)
                .accessibilityIdentifier("chat.activity")
            if let run {
                TimelineView(.periodic(from: run.started, by: 1)) { t in
                    let interval = t.date.timeIntervalSince(run.started)
                    if interval >= 2 {
                        Text(Self.time(interval)).font(Violet.text(12).monospacedDigit())
                            .foregroundStyle(Violet.inkFaint).lineLimit(1)
                            .accessibilityHidden(true)
                    }
                }
            }
        }
        .transaction { $0.animation = nil }
    }

    static func time(_ s: Double) -> String {
        let n = max(0, Int(s.rounded()))
        return n < 60 ? "\(n)s" : "\(n / 60)m \(n % 60)s"
    }
}

/// The orange dot of something live, breathing 1 → 1.25 over 1.25 s (ChatGPT's pulsing dot).
struct LiveDot: View {
    @State private var big = false
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        Circle().fill(Violet.live).frame(width: 7, height: 7)
            .scaleEffect(big ? 1.25 : 1)
            .onAppear {
                guard !still else { return }
                withAnimation(.easeInOut(duration: 0.625).repeatForever(autoreverses: true)) { big = true }
            }
    }
}

/// When it is done: one pill, "Worked for 6s", that opens to the steps.
private struct WorkedRow: View {
    let seconds: Double
    let steps: [String]
    let stopped: Bool
    @State private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                withAnimation(Violet.spring) { open.toggle() }
            } label: {
                HStack(spacing: 6) {
                    Text((stopped ? "Stopped after " : "Worked for ") + ThinkingLine.time(seconds))
                    if !steps.isEmpty {
                        Image(systemName: "chevron.right").font(.system(size: 8.5, weight: .semibold))
                            .rotationEffect(.degrees(open ? 90 : 0))
                    }
                }
                .foregroundStyle(Violet.inkSoft)
            }
            .buttonStyle(Pill())
            .disabled(steps.isEmpty)
            if open {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(steps.enumerated()), id: \.offset) { _, step in StepPill(text: step, done: true) }
                }
                .transition(.resolve)
            }
        }
    }
}

/// One step as a pill: done steps quiet with a check, the live one raised with the orange dot (gentle.systems).
struct StepPill: View {
    let text: String
    var done = true
    /// a step that wrote code: a small code mark before the check, to say it opens the code
    var opensCode = false
    var codeOpen = false
    /// drawn inside a tile that is already there (the code step)
    var bare = false
    /// false: a step that waits for you (no check, no ring)
    var working = true
    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Text(text).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                .foregroundStyle(done ? Violet.inkSoft : Violet.ink)
            Spacer(minLength: 8)
            if opensCode {
                HStack(spacing: 5) {
                    Image(systemName: "chevron.left.forwardslash.chevron.right")
                    Image(systemName: "chevron.down").rotationEffect(.degrees(codeOpen ? 180 : 0))
                }
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(Violet.inkSoft)
            }
            if done {
                Image(systemName: "checkmark").font(.system(size: 9.5, weight: .semibold)).foregroundStyle(Violet.inkFaint)
            } else if working {
                // the step being worked on: the ring building, where the check will be
                AgentRing(mode: .build).frame(width: 18, height: 18)
            }
        }
        .font(Violet.text(14))
        .padding(.horizontal, Look.current == .studio ? 20 : 16)
        .padding(.vertical, 12)
        .frame(minHeight: Look.current == .studio ? 52 : 44)
        .background(RoundedRectangle(cornerRadius: Look.current == .violet ? 6 : (Look.current == .studio ? 18 : 14), style: .continuous)
            .fill(bare ? .clear : (done ? Violet.fill : Violet.raised)))
        .frame(maxWidth: 440, alignment: .leading)
        .contentShape(Rectangle())
    }
}

/// Chat and the builder use the same line wrapping, status marks and step count.
enum PlanState: String, Equatable { case done = "Complete", now = "In progress", next = "Pending", failed = "Needs attention" }
struct PlanStep: Identifiable, Equatable { let id: Int; var text: String; var state: PlanState }

struct PlanCard: View {
    let steps: [PlanStep]
    var title: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let title {
                HStack {
                    Text(title).foregroundStyle(Violet.ink)
                    Spacer()
                    Text(progressLabel)
                        .monospacedDigit().foregroundStyle(Violet.inkSoft)
                }.font(Violet.text(13).weight(.medium))
            }
            ForEach(steps) { step in
                HStack(alignment: .top, spacing: 10) {
                    mark(step.state).frame(width: 18, height: 18)
                    Text(step.text)
                        .font(Violet.text(14).weight(step.state == .now ? .medium : .regular))
                        .foregroundStyle(step.state == .now || step.state == .failed ? Violet.ink : Violet.inkSoft)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, minHeight: 18, alignment: .leading)
                }
                .accessibilityElement(children: .combine)
                .accessibilityValue(step.state.rawValue)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Violet.raised, in: RoundedRectangle(cornerRadius: Violet.tile, style: .continuous))
    }

    private var progressLabel: String {
        if let current = steps.firstIndex(where: { $0.state == .now || $0.state == .failed }) {
            return "Step \(current + 1) of \(steps.count)"
        }
        let completed = steps.filter { $0.state == .done }.count
        return completed == 0 ? "\(steps.count) steps" : "\(completed) of \(steps.count) complete"
    }

    @ViewBuilder private func mark(_ state: PlanState) -> some View {
        switch state {
        case .done:
            Image(systemName: "checkmark").font(.system(size: 11, weight: .semibold)).foregroundStyle(Violet.inkSoft)
        case .now:
            Circle().fill(Violet.ink).frame(width: 8, height: 8)
        case .next:
            Circle().strokeBorder(Violet.inkFaint, lineWidth: 1).padding(3)
        case .failed:
            Image(systemName: "exclamationmark.circle").font(.system(size: 14)).foregroundStyle(Violet.problemInk)
        }
    }
}

/// The key over the bar when you have scrolled up: the ring at work while the agent works, an arrow once it is
/// done; either way a tap glides back to the latest.
struct BackToLatestKey: View {
    let working: Bool
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            ZStack {
                if working {
                    AgentRing(mode: .think).frame(width: 22, height: 22).transition(.opacity.combined(with: .scale(scale: 0.6)))
                } else {
                    Image(systemName: "arrow.down").transition(.opacity.combined(with: .scale(scale: 0.6)))
                }
            }
            .animation(Violet.spring, value: working)
        }
        .buttonStyle(RoundKey(dark: false, size: 36))
        .background(Violet.round.fill(Violet.raised))
        .shadow(color: .black.opacity(Look.current == .liquid ? 0.08 : 0), radius: 6, y: 2)
        .help(working ? "Your agent is working: back to the latest" : "Back to the latest")
        .accessibilityLabel(working ? "Agent working. Back to the latest" : "Back to the latest")
    }
}

/// "Share with a friend": the app itself (the file the Mac built) through the Mac's share sheet, with a line saying
/// what it is. Shown only when there is a file to send.
struct ShareWithFriend: View {
    let build: BuildCardState
    var height: CGFloat = 40
    var body: some View {
        if let file = build.file {
            ShareLink(item: file, subject: Text(build.name),
                      message: Text("I made \(build.name) for my Violet phone with my agent. Open it with Violet to try it.")) {
                Label("Share with a friend", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(Pill(kind: .raised, height: height))
        }
    }
}

/// Captures the app and destination shown in a review, then rejects a changed selection.
@MainActor
struct ReviewedAppSend {
    let appName: String
    let title: String
    let fileURL: URL?
    let phoneKey: String
    let phoneName: String
    let online: Bool
    private let candidate: StagedPromotion?
    private let fileSize: Int?
    private let fileDate: Date?

    init?(appName: String, title: String, fileURL: URL?, promotionID: String? = nil) {
        let host = AppDelegate.shared
        guard let phone = host.physicalPhone else { return nil }
        let service = host.promotionService
        let current = promotionID.flatMap { service.promotion(id: $0) }
            ?? service.latestPromotion(kind: .app, targetName: appName)
        guard current == nil || (current?.kind == .app && current?.targetName == appName) else { return nil }
        self.candidate = current
        self.appName = appName
        let active = current.flatMap { $0.state.isActive ? $0 : nil }
        self.title = active?.title ?? title
        self.fileURL = active?.artifactPath.map { URL(fileURLWithPath: $0) } ?? fileURL
        self.phoneKey = phone.key
        self.phoneName = phone.displayName
        self.online = host.physicalTenant?.online ?? false
        let values = try? self.fileURL?.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
        self.fileSize = values?.fileSize
        self.fileDate = values?.contentModificationDate
    }

    var titleText: String { "Send \(title) to \(phoneName)?" }
    var actionTitle: String { online ? "Send" : "Send when connected" }
    var detail: String {
        online ? "Your phone will show this app for installation." : "This app will be sent when \(phoneName) reconnects."
    }

    func send(done: @escaping (Bool, String) -> Void) {
        let host = AppDelegate.shared
        guard host.physicalPhone?.key == phoneKey else {
            done(false, "The selected phone changed. Review the destination again.")
            return
        }
        let service = host.promotionService
        guard online == (host.physicalTenant?.online ?? false) else {
            done(false, "The connection changed. Review the app again.")
            return
        }
        guard !service.activePromotions.contains(where: { $0.holdsSends }) else {
            done(false, "Finish the previous send on your phone or check its progress in Preview.")
            return
        }
        let latest = service.latestPromotion(kind: .app, targetName: appName)
        guard latest?.id == candidate?.id, latest?.revision == candidate?.revision,
              latest?.localSeq == candidate?.localSeq, latest?.state == candidate?.state else {
            done(false, "This app changed while the review was open. Review the latest version again.")
            return
        }
        if let candidate, candidate.targetPhoneKey != nil && candidate.targetPhoneKey != phoneKey {
            done(false, "This change belongs to another phone. Review it with that phone selected.")
            return
        }
        if let candidate, ![PromotionState.staged, .failed, .dismissed].contains(candidate.state) {
            done(false, "This version has already been sent or replaced. Check its current status before sending again.")
            return
        }
        let values = try? fileURL?.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
        guard values?.fileSize == fileSize, values?.contentModificationDate == fileDate else {
            done(false, "The app was rebuilt while the review was open. Review the latest version again.")
            return
        }
        let promo: StagedPromotion
        if let candidate, candidate.state.isActive {
            promo = candidate
        } else {
            promo = service.stage(kind: .app, targetName: appName, title: title,
                summary: "Built on this Mac", artifactPath: fileURL?.path,
                workspacePath: host.emulatorTenant?.workspace.path)
        }
        host.promoteDraftToPhysicalPhone(id: promo.id, done: done)
    }
}

/// Reusable promotion button for BuildRow and other surfaces.
/// Review names the app and selected phone before sending.
struct PromoteToPhoneButton: View {
    let appName: String
    let title: String
    let fileURL: URL?
    var promotionID: String? = nil
    var accessibilityID: String = "chat.build.review"
    var onNotice: ((String) -> Void)? = nil

    @ObservedObject private var host = AppDelegate.shared
    @ObservedObject private var promotions = AppDelegate.shared.promotionService
    @State private var sending = false
    @State private var review: ReviewedAppSend?
    @State private var reviewing = false

    private var matchedPromotion: StagedPromotion? {
        if let promotionID, let exact = promotions.promotion(id: promotionID) { return exact }
        return promotions.latestPromotion(kind: .app, targetName: appName)
    }

    var body: some View {
        if let physical = host.physicalPhone {
            let online = host.physicalTenant?.online ?? false
            let state = matchedPromotion?.state
            let canSend = (state == nil || state == .staged || state == .failed || state == .dismissed)
                && (matchedPromotion?.targetPhoneKey == nil || matchedPromotion?.targetPhoneKey == physical.key)
            Button {
                review = ReviewedAppSend(appName: appName, title: title, fileURL: fileURL, promotionID: promotionID)
                reviewing = review != nil
            } label: {
                Label(buttonTitle(state, online: online), systemImage: state == .promoted ? "checkmark.circle" : "paperplane")
            }
            .buttonStyle(Pill(kind: .raised, height: 40))
            .disabled(sending || !canSend)
            .accessibilityIdentifier(accessibilityID)
            .help("Review sending \(title) to \(physical.displayName)")
            .confirmationDialog(review?.titleText ?? "Send to phone?", isPresented: $reviewing, titleVisibility: .visible) {
                Button(review?.actionTitle ?? "Send") { send() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(review?.detail ?? "Review the app and destination before sending.")
            }
        }
    }

    private func send() {
        guard let review else { return }
        sending = true
        onNotice?("")
        review.send { _, message in
            sending = false
            onNotice?(message)
        }
    }

    private func buttonTitle(_ state: PromotionState?, online: Bool) -> String {
        if sending { return "Sending…" }
        if let key = matchedPromotion?.targetPhoneKey, key != host.physicalPhone?.key { return "For another phone" }
        switch state {
        case .queued: return "Queued for phone"
        case .offered: return "Continue on phone"
        case .promoting: return "Sending…"
        case .promoted: return "Installed on phone"
        case .superseded: return "Newer version available"
        case .failed: return "Retry Send"
        default: return online ? "Send to phone" : "Send when connected"
        }
    }
}

private struct BuildRow: View {
    let id: String
    let build: BuildCardState
    /// the phone it is for, as a value: the row does not watch the host
    var device: PairedPhone? = nil
    let stop: () -> Void
    let retry: () -> Void
    /// a key under the sentence that says where the app is ("Once", "Always", "Try again")
    var placeKey: (String) -> Void = { _ in }
    let share: () -> Void
    /// opens the app on the phone, when the Mac knows its name there
    var open: (() -> Void)? = nil
    /// puts the cursor in this chat's composer, to say what to change (a chat never opens App Studio)
    var change: () -> Void = {}
    @Environment(\.showPhone) private var showPhone
    /// read when the code is opened, not watched: a card is not drawn again for what the host does
    private var host: HostModel { AppDelegate.shared }
    @State private var sendToVioletNotice: String?

    var body: some View {
        steps.frame(maxWidth: .infinity, alignment: .leading).padding(.trailing, textInset)
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 8) {
            if running {
                HStack(spacing: 7) {
                    AgentRing(mode: build.status == .queued ? .load : .build)
                        .frame(width: 28, height: 28)
                    Text(build.activity).font(Violet.text(14).weight(.medium))
                        .foregroundStyle(Violet.inkSoft).lineLimit(1)
                }
                .padding(.leading, -5)
                .accessibilityIdentifier("chat.build.activity")
            }
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(build.displayTitle).font(Violet.text(16).weight(.medium)).foregroundStyle(Violet.ink)
                Spacer(minLength: 0)
                time
            }
            if !running {
                Text(label).font(Violet.text(13).weight(.medium))
                    .foregroundStyle(build.status == .failed ? Violet.problemInk : Violet.inkSoft)
            }
            // checked and not installed yet: why, in a sentence (nothing when it is about to be)
            if build.waitsToInstall { WaitingToInstallReason().environment(\.buildHandOff, handOff.about(build)) }
            BuildPanel(build: build,
                       workspace: build.deviceID.flatMap { host.tenants[$0]?.workspace } ?? (build.deviceID == nil ? host.emulatorTenant?.workspace : nil))
            GitHubShareLine(build: build)
            StudioActions {
                switch build.status {
                case .done:
                    // "Install on your handset?": once, or from now on
                    ForEach(build.placeKeys, id: \.self) { key in
                        Button(key) { placeKey(key) }
                            .buttonStyle(Pill(kind: key == build.placeKeys.first ? .dark : .raised, height: 40))
                            .accessibilityIdentifier("chat.build.\(id).place.\(key)")
                    }
                    if build.installed {
                        Button {
                            // (the panel is the emulator's: opening on a phone must not start it)
                            if buildDevice?.isEmulator != false { showPhone() }
                            open?()
                        } label: { Label(openLabel, systemImage: buildDevice?.isEmulator == true ? "play.rectangle" : "iphone") }.buttonStyle(Pill(kind: .dark, height: 40))
                            .help(buildDevice.map { $0.isEmulator ? "Open in Preview" : "Open on \($0.displayName)" } ?? "Open this app")
                        if buildDevice?.isEmulator != false, let appName = build.appName {
                            PromoteToPhoneButton(
                                appName: appName,
                                title: build.name,
                                fileURL: build.file,
                                accessibilityID: "chat.build.\(id).review",
                                onNotice: { msg in
                                    sendToVioletNotice = msg.isEmpty ? nil : msg
                                }
                            )
                        }
                        Menu {
                            Button(BuildCardActions.Key.change.rawValue, action: change)
                                .accessibilityIdentifier("chat.build.\(id).change")
                            Button("Share to the Store", action: share)
                            ShareWithFriend(build: build)
                        } label: { Label("More", systemImage: "ellipsis") }
                        .menuStyle(.button).menuIndicator(.hidden).buttonStyle(Pill(height: 40))
                        .accessibilityIdentifier("chat.build.\(id).more")
                    } else if build.waitsToInstall {
                        // installs it, or changes what stands in the way; no key when neither can be done
                        WaitingToInstallKey().environment(\.buildHandOff, handOff.about(build))
                    } else if build.isApp, !build.superseded, build.place.isEmpty {
                        ShowPreviewKey()
                    }
                case .failed, .stopped:
                    // Try again, and Say what to change (in this chat); an earlier try above a newer one has neither
                    ForEach(BuildCardActions.keys(retries: build.retryLabel != nil), id: \.self) { key in
                        switch key {
                        case .tryAgain:
                            let label = build.retryLabel ?? key.rawValue
                            Button(label.prefix(1).uppercased() + label.dropFirst(), action: retry).buttonStyle(Pill(kind: .dark, height: 40))
                                .accessibilityIdentifier("chat.build.\(id).retry")
                        case .change:
                            Button(key.rawValue, action: change).buttonStyle(Pill(kind: .raised, height: 40))
                                .accessibilityIdentifier("chat.build.\(id).change")
                        }
                    }
                case .running, .queued:
                    ShowPreviewKey()
                    if build.canStop { Button("Stop", action: stop).buttonStyle(Pill(kind: .raised, height: 40)) }
                }

            }
            .padding(.top, 2)
            .geometryGroup()
            if let sendToVioletNotice {
                Text(sendToVioletNotice).font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
            }
        }
        // the card moves when a step comes or goes, never for each letter of code that arrives
        .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: motion)
    }

    private var buildDevice: PairedPhone? { device }

    private var openLabel: String {
        guard let device = buildDevice else { return "Open app" }
        return device.isEmulator ? "Open in Preview" : "Open on phone"
    }

    private var installedLabel: String {
        guard let device = buildDevice else { return "Installed and ready to open" }
        return device.isEmulator ? "Installed in Preview" : "Installed on \(device.displayName)"
    }

    private var running: Bool { build.status == .running || build.status == .queued }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// ready to be installed, or why not: the words for a build that waits come from this one decision
    @Environment(\.buildHandOff) private var handOff
    private var motion: String { "\(build.status)|\(build.steps.count)|\(build.installed)|\(build.waitsToInstall)|\(build.code == nil)|\(build.place)" }
    private var label: String {
        switch build.status {
        case .queued: return "Waiting"
        case .running: return build.activity
        // (something else the agent did on the phone has nothing to install)
        case .done:
            // where it is, in the one sentence BuildPlace wrote for it
            if !build.place.isEmpty { return build.place }
            return !build.isApp ? "Done" : build.installed ? installedLabel
                : build.superseded ? "A newer build took its place"
                : "Checked on this Mac · " + BuildHandOff.waiting(handOff.about(build).decision, onPhone: handOff.about(build).onPhone)
        case .failed: return "Needs you"
        case .stopped: return "Stopped"
        }
    }

    @ViewBuilder private var time: some View {
        if build.status == .running, let started = build.started {
            TimelineView(.periodic(from: .now, by: 1)) { t in
                Text(ThinkingLine.time(t.date.timeIntervalSince(started))).font(Violet.text(12.5).monospacedDigit()).foregroundStyle(Violet.inkFaint)
            }
        } else if let s = build.seconds {
            Text(ThinkingLine.time(s)).font(Violet.text(12.5).monospacedDigit()).foregroundStyle(Violet.inkFaint)
        }
    }
}

/// A yes the agent needs before it acts: the exact action and three answers.
private struct ApprovalCard: View {
    let approval: ApprovalState
    let once: () -> Void
    let always: () -> Void
    let deny: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Caps("Needs your approval", color: Violet.live)
            Text(approval.title).font(Violet.text(16)).foregroundStyle(Violet.ink)
            Text(approval.detail).font(Violet.text(13.5)).foregroundStyle(Violet.inkSoft)
                .lineSpacing(2).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 6) {
                Spacer()
                Button("Not now", action: deny).buttonStyle(Pill())
                    .accessibilityIdentifier("chat.approval.deny")
                Button("Always on this phone", action: always).buttonStyle(Pill())
                    .accessibilityIdentifier("chat.approval.always")
                Button("Allow", action: once).buttonStyle(Pill(kind: .dark)).keyboardShortcut(.defaultAction)
                    .accessibilityIdentifier("chat.approval.allow")
            }
            .padding(.top, 6)
        }
        .padding(18)
        .background(RoundedRectangle(cornerRadius: Violet.card, style: .continuous).fill(Violet.raised))
    }
}

/// The queue: messages waiting for the agent to finish (Cmd-Return), on a tray joined to the composer's top. Each
/// can go now or be taken out.
private struct QueueTray: View {
    let queued: [QueuedMessage]
    let sendNow: (UUID) -> Void
    let remove: (UUID) -> Void

    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(queued.enumerated()), id: \.element.id) { i, q in
                if i > 0 { Rectangle().fill(Violet.line).frame(height: 1).padding(.horizontal, 12) }
                HStack(spacing: 10) {
                    Image(systemName: "arrow.turn.down.right").font(.system(size: 10, weight: .medium)).foregroundStyle(Violet.inkFaint)
                    Text(q.text).foregroundStyle(Violet.inkSoft).lineLimit(1)
                    Spacer(minLength: 8)
                    Button("Send now") { sendNow(q.id) }
                        .buttonStyle(Pill(height: 26)).fixedSize()
                        .foregroundStyle(Violet.ink)
                    Button { remove(q.id) } label: {
                        Image(systemName: "xmark").font(.system(size: 9, weight: .semibold)).frame(width: 18, height: 18)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Violet.inkFaint)
                    .accessibilityLabel("Take it out of the queue")
                }
                .font(Violet.text(13))
                .padding(.horizontal, 14)
                .frame(minHeight: 38)
                .transition(.opacity)
            }
        }
        .padding(.bottom, 6)
        .background(
            UnevenRoundedRectangle(topLeadingRadius: Look.current == .violet ? 6 : 14, bottomLeadingRadius: 0,
                                   bottomTrailingRadius: 0, topTrailingRadius: Look.current == .violet ? 6 : 14, style: .continuous)
                .fill(Violet.fillHover)
        )
        .padding(.bottom, -6)
        .animation(Violet.spring, value: queued)
    }
}

/// Content fades under the top of the window instead of a line (Apple's scroll edge, where the system has it).
private struct SoftEdges: ViewModifier {
    func body(content: Content) -> some View {
        // a plain fade into the ground at the top edge; the system's soft edge is a blur, and studio has no glass
        content.mask(LinearGradient(stops: [.init(color: .clear, location: 0), .init(color: .black, location: 0.05),
                                            .init(color: .black, location: 1)], startPoint: .top, endPoint: .bottom))
    }
}

/// The mission a chat took on, at the top of it: a flag, what it is and what it is worth, and where it stands.
private struct MissionBanner: View {
    let mission: Mission
    let planning: Bool
    let hasPlan: Bool
    let builds: [BuildCardState]
    /// an earlier chat: it is not starting anything
    var putAway = false

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "flag").font(.system(size: 16, weight: .regular)).foregroundStyle(Violet.ink)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 3) {
                Text("Mission · \(mission.kind.rawValue)").font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
                Text(mission.name).font(Violet.text(17)).foregroundStyle(Violet.ink).lineLimit(1)
            }
            Spacer(minLength: 8)
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text("\(mission.points)").font(Violet.display(26)).monospacedDigit()
                Text("pt").font(Violet.text(12)).foregroundStyle(Violet.inkSoft)
            }
            .foregroundStyle(Violet.ink)
            HStack(spacing: 7) {
                if stage == "Building" { LiveDot() }
                Text(stage).contentTransition(.opacity)
            }
            .font(Violet.text(13))
            .foregroundStyle(Violet.ink)
            .padding(.horizontal, 12)
            .frame(height: 30)
            .background(Violet.pill.fill(Violet.fill))
            .transaction { $0.animation = nil }
        }
        .padding(.leading, 18)
        .padding(.trailing, 12)
        .padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: Violet.card, style: .continuous).fill(Violet.raised))
        .overlay(RoundedRectangle(cornerRadius: Violet.card, style: .continuous).strokeBorder(Violet.edge, lineWidth: 1))
    }

    private var stage: String {
        if let build = builds.last {
            switch build.status {
            case .running: return "Building"
            case .queued: return "Queued"
            case .failed: return "Needs you"
            case .stopped: return "Stopped"
            case .done: return build.installed ? "Installed" : "Built"
            }
        }
        if mission.openEnded { return "Choosing the idea" }
        // (an earlier chat whose app this Mac no longer holds a card for is not starting it)
        if mission.kind == .apps { return putAway ? "Mission" : "Starting" }
        if planning { return hasPlan ? "Working" : "Planning" }
        return hasPlan ? "Plan ready" : "Mission"
    }
}



/// The chat's chapters on its right edge, as ChatGPT marks a long conversation: a short line for each thing you
/// asked. The lines swell under the pointer like a magnifier; the one you are on is ink, and one card beside it says
/// what you asked and how the answer began. The card glides from line to line. Click to go there.
private struct ChapterRail: View, Equatable {
    struct Chapter: Identifiable, Equatable { let id: String; let ask: String; let reply: String }
    let chapters: [Chapter]
    let jump: (String) -> Void
    /// the same asks draw the same lines (the jump goes through the conversation's own keys, which stay current)
    static func == (a: Self, b: Self) -> Bool { a.chapters == b.chapters }
    @State private var open = false
    @State private var over: String?
    /// the pointer on the lines or the list, and in the margin around them while the list is open
    @State private var inRail = false
    @State private var inMargin = false
    @State private var closing: DispatchWorkItem?

    /// Open while the pointer is on the rail, the list or a small margin round them; closed a fifth of a second after
    /// it leaves (coming back cancels that), so an overshoot is forgiven but leaving on purpose closes it at once.
    private func follow() {
        if inRail || inMargin {
            closing?.cancel()
            closing = nil
            if !open { withAnimation(.easeOut(duration: 0.14)) { open = true } }
        } else if closing == nil {
            let close = DispatchWorkItem {
                withAnimation(.easeOut(duration: 0.14)) { open = false }
                over = nil
                closing = nil
            }
            closing = close
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2, execute: close)
        }
    }

    /// the most lines drawn: a long chat keeps a line for each of its latest asks, under one short line for the rest
    static let most = 12

    /// The lines for the latest `count` asks, with how many earlier ones there are over them.
    private func lines(_ count: Int) -> some View {
        let shown = chapters.suffix(count)
        return VStack(alignment: .trailing, spacing: 7) {
            if chapters.count > shown.count {
                // the earlier asks, as one shorter line (hover lists them all)
                Capsule().fill(Violet.inkFaint.opacity(0.5))
                    .frame(width: 7, height: 2)
                    .accessibilityLabel("\(chapters.count - shown.count) earlier asks")
            }
            ForEach(shown) { c in
                Capsule().fill(over == c.id ? Violet.ink : Violet.inkFaint)
                    .frame(width: 14, height: 2)
            }
        }
        .padding(.vertical, 8).padding(.horizontal, 4)
        .contentShape(Rectangle())
    }

    // Hovering the lines opens every question asked, as a list beside them; the one under the pointer is tinted and
    // its line darkens. Nothing moves but the list fading in, and the hovered row's tint. A long chat's list
    // scrolls inside its card, from the latest ask up, and its lines never run past the conversation's height.
    var body: some View {
        if chapters.count >= 2 {
            HStack(alignment: .center, spacing: 10) {
                if open {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(chapters) { c in
                                Button { jump(c.id) } label: {
                                    Text(c.ask.prefix(120).replacingOccurrences(of: "\n", with: " "))
                                        .font(Violet.text(13)).lineLimit(1)
                                        .foregroundStyle(over == c.id ? Violet.ink : Violet.inkSoft)
                                        .frame(width: 240, alignment: .leading)
                                        .padding(.horizontal, 12).frame(height: 32)
                                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(over == c.id ? Violet.hoverTint : .clear))
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .onHover { if $0 { over = c.id } }
                                .accessibilityIdentifier("chat.chapter")
                            }
                        }
                        .padding(6)
                    }
                    .scrollIndicators(.never)
                    .defaultScrollAnchor(.bottom)
                    // nine asks tall at most; a shorter list is as tall as it is
                    .frame(width: 276, height: min(CGFloat(chapters.count), 9) * 34 + 10)
                    .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Violet.raised))
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(Violet.edge, lineWidth: 1))
                    .transition(.opacity)
                }
                // as many lines as the height has room for
                ViewThatFits(in: .vertical) {
                    lines(Self.most)
                    lines(Self.most / 2)
                    lines(Self.most / 4)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Chapters: \(chapters.count) asks")
                // without a pointer (VoiceOver, a test): pressing the lines opens and closes the list
                .accessibilityAddTraits(.isButton)
                .accessibilityAction { withAnimation(.easeOut(duration: 0.14)) { open.toggle() } }
                .accessibilityIdentifier("chat.chapters")
            }
            // the gap between the lines and the list belongs to them, so crossing it never counts as leaving
            .contentShape(Rectangle())
            .onHover { inside in inRail = inside; follow() }
            // While open, a small margin forgives an overshoot (hover intent, not a trap): 10 above, below and on the
            // list's side, 18 towards the window's edge, where the pointer tends to run past the lines.
            .background {
                if open {
                    Color.clear
                        .contentShape(Rectangle())
                        .padding(EdgeInsets(top: -10, leading: -10, bottom: -10, trailing: -18))
                        .onHover { inside in inMargin = inside; follow() }
                }
            }
            .animation(.easeOut(duration: 0.1), value: over)
        }
    }
}


/// An app the agent proposes: its name, what it is, and the one next step. With a phone (or the emulator) paired
/// it builds there; without one it offers the emulator or your phone. Nothing else.
private struct ProposalCard: View {
    let title: String
    let brief: String
    let build: ((String, String) -> Void)?
    let pair: () -> Void
    let ask: (String) -> Void
    @Environment(\.showPhone) private var showPhone
    @State private var started = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(Violet.text(18)).foregroundStyle(Violet.ink)
                Text(brief).font(Violet.text(14)).foregroundStyle(Violet.inkSoft).lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 8) {
                if started {
                    AgentRing(mode: .load).frame(width: 18, height: 18)
                    Text("Building it").font(Violet.text(13.5)).foregroundStyle(Violet.ink)
                } else if let build {
                    Button { withAnimation(Violet.spring) { started = true }; build(title, brief); showPhone() } label: {
                        Label("Build it", systemImage: "hammer")
                    }
                    .buttonStyle(Pill(kind: .dark, height: 34))
                } else {
                    Button(action: showPhone) { Label("Build it on the emulator", systemImage: "iphone") }
                        .buttonStyle(Pill(kind: .dark, height: 34))
                        .help("The emulator is a Violet phone on this Mac. Start it, connect it once, and it builds there.")
                    Button("Pair your phone", action: pair).buttonStyle(Pill(kind: .raised, height: 34))
                }
            }
            .animation(Violet.spring, value: started)
        }
        .padding(20)
        .frame(maxWidth: 520, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Violet.card, style: .continuous).fill(Violet.raised))
        .overlay(RoundedRectangle(cornerRadius: Violet.card, style: .continuous).strokeBorder(Violet.edge, lineWidth: 1))
    }
}


/// The source a build is writing, as it is written: monospaced, the newest lines in view.
private struct CodeView: View {
    let code: String
    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                Text(code)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(Violet.ink)
                    .lineSpacing(2)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                Color.clear.frame(height: 1).id("end")
            }
            .onAppear { proxy.scrollTo("end", anchor: .bottom) }
            .onChange(of: code) { _, _ in withAnimation(.easeOut(duration: 0.2)) { proxy.scrollTo("end", anchor: .bottom) } }
        }
        .frame(width: 520, height: 420)
        .background(Violet.raised)
    }
}


/// Code stays in one predictable place throughout the run, including after installation.
struct BuildPanel: View {
    let build: BuildCardState
    var workspace: URL?
    @State private var expanded = false
    @State private var savedSource: String?
    @State private var copied = false
    /// ready to be installed, or why not: the plan's last step says it while the app waits
    @Environment(\.buildHandOff) private var handOff
    private var live: Bool { build.status == .queued || build.status == .running }
    private var source: String? { build.code ?? savedSource }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // (the four steps are an app's: something else the agent did on the phone has its words under Details)
            // (and the plan stays while a checked app waits to be installed: three steps done, the last still to come)
            if build.isApp, build.status != .done || build.waitsToInstall {
                PlanCard(steps: build.plan(waiting: BuildHandOff.waiting(handOff.about(build).decision, onPhone: handOff.about(build).onPhone)), title: "Plan")
            }
            if build.isApp { code }
            BuildDetails(build: build)
        }
    }

    private var code: some View {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 10) {
                    Button {
                        withAnimation(Violet.lift) { expanded.toggle() }
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "chevron.left.forwardslash.chevron.right").frame(width: 18)
                            Text("Code").font(Violet.text(14).weight(.medium))
                            Spacer(minLength: 2)
                            Image(systemName: "chevron.down").font(.system(size: 11, weight: .medium))
                                .rotationEffect(.degrees(expanded ? 180 : 0))
                        }.frame(height: 42).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(expanded ? "Hide code" : "Show code")
                    .accessibilityIdentifier("build.code")
                    if expanded, let source {
                        Button(copied ? "Copied" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(source, forType: .string)
                            copied = true
                        }.buttonStyle(Pill(height: 26)).accessibilityIdentifier("build.code.copy")
                            .task(id: copied) {
                                guard copied else { return }
                                try? await Task.sleep(for: .seconds(1.5))
                                if !Task.isCancelled { copied = false }
                            }
                    }
                }.padding(.horizontal, 16)
                if expanded {
                    Divider()
                    if let source {
                        ScrollView([.horizontal, .vertical]) {
                            Text(verbatim: source).font(.system(size: 12, design: .monospaced))
                                .textSelection(.enabled).fixedSize().padding(14)
                        }
                        .frame(maxWidth: .infinity, minHeight: 180, maxHeight: 260, alignment: .topLeading)
                        .transaction { $0.animation = nil }
                    } else {
                        Text(live ? "Code will appear here as the agent writes." : "No source file is available for this build on this Mac.")
                            .font(Violet.text(13)).foregroundStyle(Violet.inkSoft).padding(16)
                    }
                }
            }
            .foregroundStyle(Violet.ink)
            .background(Violet.raised, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .task(id: expanded && !live && build.code == nil ? build.appName : nil) {
                savedSource = nil
                guard expanded, !live, build.code == nil, let workspace, let name = build.appName else { return }
                let source = await Task.detached(priority: .userInitiated) {
                    YourAppsCatalog.localSource(for: name, in: workspace)
                }.value
                if !Task.isCancelled { savedSource = source }
            }
    }
}

struct StudioActions<Content: View>: View {
    @ViewBuilder var content: () -> Content
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { content() }.fixedSize(horizontal: true, vertical: false)
            VStack(alignment: .leading, spacing: 8) { content() }
        }
    }
}

extension BuildCardState {
    /// What heads its card and its page: the app's name (read out of the brief when the agent handed one over), or
    /// "New app" when there is none to be found. The whole request stays under Details. Everywhere else a build is
    /// named (its row, its tile, sharing and sending it) it is `name`.
    var displayTitle: String { heading }
    var activity: String {
        if status == .queued { return "Waiting to start" }
        if macPlan && position < 2 {
            if detail == "Thinking it through" { return "Planning the app" }
            if detail == "Starting the writer" { return "Starting the agent" }
            return "Preparing the workspace"
        }
        if macPlan && position == 2 { return detail.hasPrefix("Fixing") ? "Fixing the app" : "Writing the app" }
        if macPlan && position == 3 { return "Checking the app" }
        if position == 3.5 { return "Ready to install" }
        if position > 3.5 && position < 4 { return "Installing the app" }
        return AgentActivity.summary(detail, fallback: "Working on the app")
    }

    /// `waiting`: what the last step says while the app is checked and not installed yet.
    func plan(waiting: String = "Install the app") -> [PlanStep] {
        let failed = status == .failed || status == .stopped
        let stage = AppBuildProgress.stage(position: position, detail: detail, mac: macPlan, hasCode: code != nil)
        let names = macPlan
            ? ["Prepare the workspace", "Write the app", "Check it on this Mac", "Install the app"]
            : ["Review the request", "Write the app", "Build and check the app", "Install the app"]
        // checked, and waiting for somewhere to be installed: nothing is being worked on, and one step is left
        if status == .done, waitsToInstall {
            return names.indices.map { i in
                PlanStep(id: i, text: i == names.count - 1 ? waiting : names[i], state: i == names.count - 1 ? .next : .done)
            }
        }
        return names.enumerated().map { i, name in
            let active = i == stage
            let status: PlanState = active ? (failed ? .failed : .now) : i < stage ? .done : .next
            let action = failed ? name : activity
            return PlanStep(id: i, text: active ? action : name, state: status)
        }
    }
}

struct BuildDetails: View {
    let build: BuildCardState
    @State private var open = false
    var body: some View {
        let failed = build.status == .failed || build.status == .stopped
        if failed {
            // what went wrong, once, in one sentence; the rest of what the build said is under Details
            let said = BuildName.firstSentence(build.detail, limit: 160)
            Text(said.isEmpty || AgentActivity.technical(said) ? "See Details for the last reported step." : said)
                .font(Violet.text(13)).foregroundStyle(Violet.problemInk).lineLimit(3)
        }
        if build.title != build.displayTitle || !build.steps.isEmpty || failed {
            // (the Mac's own disclosure group opens from its small triangle alone, not from the word beside it:
            // here the whole line is the key, as the Code tile's is)
            VStack(alignment: .leading, spacing: 8) {
                Button { withAnimation(Violet.lift) { open.toggle() } } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                            .rotationEffect(.degrees(open ? 90 : 0))
                        Text("Details")
                        Spacer(minLength: 0)
                    }
                    .frame(minHeight: 22).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(open ? "Hide details" : "Show details")
                .accessibilityIdentifier("build.details")
                if open {
                    ScrollView {
                        Text(([build.title] + build.steps + [build.detail]).joined(separator: "\n\n"))
                            .font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: 190)
                    .transaction { $0.animation = nil }
                }
            }.font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
        }
    }
}
