// The shell: a sidebar flush against the window's left edge and a top bar over the current page.
// The sidebar holds New chat, phone pairing, and navigation for chats and apps.
import AppKit
import SwiftUI

/// What the window shows of the phone, for the Violet phone tab.
struct SidebarPhone {
    var name: String
    var online: Bool
    var state: String
    var working: Bool
}

enum ShellTab {
    case agent, phone
}

/// Where the agent's ring stands in a conversation; both styles keep the same alignment.
enum RingPlace: String, CaseIterable, Identifiable {
    case above, named
    var id: String { rawValue }
    var name: String {
        switch self {
        case .above: return "Above the reply"
        case .named: return "Above, with the agent’s name"
        }
    }
    var short: String { self == .above ? "Above" : "With name" }
}

/// Memoizes `AgentShell.coexistingApps` by exact input value equality so multiple reads inside
/// `AgentShell.body` and unrelated SwiftUI invalidations never re-run `YourAppsCatalog.reconcile`
/// or `FileManager.fileExists` (`localShareFile`) when build/inventory inputs have not changed.
/// The builds you dismissed: they failed or were stopped, and you do not want them listed any more. Kept by the
/// card's name and when it began (a phone's agent numbers its tasks from one again when it restarts). A dismissed
/// build leaves the sidebar and Your apps; its card stays in the chat.
final class DismissedBuilds: ObservableObject {
    static let shared = DismissedBuilds()
    private static let name = "dismissedBuilds"
    /// (the preview keeps them for as long as it runs, and writes nothing)
    private let saves = PreviewScreen.requested == nil
    private var order: [String]
    @Published private(set) var keys: Set<String>

    private init() {
        order = saves ? AgentIsolation.defaults.stringArray(forKey: Self.name) ?? [] : []
        keys = Set(order)
    }

    static func key(_ item: ConversationItem) -> String { "\(item.id)@\(Int(item.at.timeIntervalSince1970))" }

    func dismiss(_ items: [ConversationItem]) {
        let new = items.map(Self.key).filter { !keys.contains($0) }
        guard !new.isEmpty else { return }
        // the latest few hundred are enough: older builds are long out of every list
        order = Array((order + new).suffix(400))
        keys = Set(order)
        if saves { AgentIsolation.defaults.set(order, forKey: Self.name) }
    }
}

final class CoexistingAppsMemo {
    struct BuildDigest: Equatable {
        let id: String
        let at: Date
        let card: BuildCardState
    }

    struct Key: Equatable {
        let isCoexisting: Bool
        let shownKey: String?
        let emuKey: String?
        let hasPreview: Bool
        let physKey: String?
        let physName: String?
        let emuInventory: PhoneAppInventory
        let physInventory: PhoneAppInventory
        let singleInventory: PhoneAppInventory
        let emuWorkspace: URL?
        let physWorkspace: URL?
        let singleWorkspace: URL?
        let builds: [BuildDigest]
    }

    typealias Value = (builders: [BuilderSummary], emptyState: YourAppsCatalog.EmptyState, isOfflineCached: Bool, canOpenOnPhone: Bool)

    private var lastKey: Key?
    private var lastValue: Value?

    func resolve(key: Key, compute: () -> Value) -> Value {
        if let lastKey, let lastValue, lastKey == key {
            return lastValue
        }
        let next = compute()
        lastKey = key
        lastValue = next
        return next
    }

    static func digest(_ items: [ConversationItem]) -> [BuildDigest] {
        var out: [BuildDigest] = []
        for item in items {
            if case .build(let card) = item.kind {
                out.append(BuildDigest(id: item.id, at: item.at, card: card))
            }
        }
        return out
    }
}

struct AgentShell<PhonePage: View>: View {
    let state: ConversationState
    let actions: ConversationActions
    @ObservedObject var chats: ChatStore
    /// what is being written: held, not observed (the composer observes it)
    let draft: DraftStore
    let phone: SidebarPhone?
    let pair: () -> Void
    var start: AgentPlace = .current
    var startTab: ShellTab = .agent
    var showBuyVioletOverride: Bool? = nil
    @ViewBuilder var phonePage: PhonePage

    /// Wait across provider startup without turning a button press into an editable draft.
    private enum FirstTurn {
        case newApp
        case mission(Mission)
        var title: String {
            switch self {
            case .newApp: return "New app"
            case .mission(let m): return m.name
            }
        }
    }
    @State private var waitingForAgent: FirstTurn?
    @State private var firstTurnFailed = false
    @State private var retryProblem = false
    /// the mission list asked for in a made-up window, which has no chat to keep it
    @State private var missionTurns: [ConversationItem] = []
    @State private var place = AgentPlace.current
    @State private var tab = ShellTab.agent
    @AppStorage("sidebar") private var sidebar = true
    @AppStorage("appearance") private var appearance: Appearance = .system
    @AppStorage("ringPlace") private var ringPlace: RingPlace = .above
    @AppStorage("keyTone") private var keyTone: KeyTone = .black
    @AppStorage("theme") private var theme: Theme = .aluminium
    @ObservedObject private var workspace = ExternalWorkspace.shared
    @State private var phonePanel = false
    @State private var fitsBothPanels = false
    @State private var previewRequested = false
    @State private var composerFocusRequest = 0
    @State private var coexistingMemo = CoexistingAppsMemo()
    /// the phone beside the conversation; the Violet phone tab already shows the phone itself, so not there
    private var chatCollapsed: Bool {
        guard workspace.chatHidden, tab == .agent else { return false }
        switch place {
        case .current, .chat: return true
        default: return false
        }
    }
    private var panelShown: Bool {
        !chatCollapsed && phonePanel && tab == .agent && place != .settings && place != .buyViolet
            && (fitsBothPanels || !sidebar || previewRequested)
    }
    private var sidebarShown: Bool { sidebar && (chatCollapsed || fitsBothPanels || !panelShown) }
    @ObservedObject private var host = AppDelegate.shared
    @ObservedObject private var dismissed = DismissedBuilds.shared

    private var showBuyViolet: Bool {
        showBuyVioletOverride ?? (!host.requiresPhysicalPhoneSelection && DeviceCoexistence.shouldShowBuyViolet(phones: host.saved.phones))
    }

    @ObservedObject private var updater = AppUpdater.shared
    @ObservedObject private var router = ShellRouter.shared
    @ObservedObject private var onboarding = AppDelegate.shared.onboarding

    /// Your apps as the page that follows a build needs them: which app each is, and on which device.
    private static func listed(_ builders: [BuilderSummary]) -> [YourAppsCatalog.Listed] {
        builders.map {
            YourAppsCatalog.Listed(id: $0.id, app: $0.build.app, scope: $0.origin.storageKey,
                                   active: $0.build.status == .running || $0.build.status == .queued)
        }
    }

    /// the build running now, if any
    private func runningBuild(_ builders: [BuilderSummary]) -> BuilderSummary? {
        builders.first { $0.build.status == .running || $0.build.status == .queued }
    }

    private func showPhone() {
        previewRequested = true
        preparePreview()
    }

    // Keep Preview running for a build without covering the chat on smaller screens.
    private func preparePreview() {
        openPhonePanel()
        if !Emulator.shared.on && Snapshot.directory == nil && PreviewScreen.requested == nil { Emulator.shared.start() }
    }

    /// The owner pressed a key that is about Preview: it comes into view, also where the window has no room for both.
    private func revealPhonePanel() {
        previewRequested = true
        openPhonePanel()
    }

    private func openPhonePanel() {
        router.panel = true
        withAnimation(Violet.glide) { phonePanel = true }
    }

    /// The hand-off as the build cards, the build pages and the Preview panel read it (nothing in a made-up window).
    private var handOff: BuildHandOffContext {
        let made = PreviewScreen.requested != nil || Snapshot.directory != nil
        return BuildHandOffContext(decision: made ? nil : host.buildHandOff, panelOpen: panelShown,
                                   onPhone: false, act: { installWaiting() },
                                   previewOnlyDecision: made ? nil : host.previewOnlyHandOff,
                                   previewOnlyAct: { installWaiting(previewOnly: true) })
    }

    /// The key under a build that waits to be installed. It asks for the hand-off (which installs when Preview is
    /// ready), and otherwise changes the one thing that stands in the way. Nothing here waits or tries again:
    /// the install follows from Preview becoming ready (HostModel.handOffWaitingBuilds).
    /// `previewOnly`: the build is for Preview alone, so the key is about Preview also while a phone is shown.
    private func installWaiting(previewOnly: Bool = false) {
        let shown = host.handOffWaitingBuilds()
        let decision = previewOnly ? host.previewOnlyHandOff : shown
        switch BuildHandOff.remedy(decision, panelOpen: panelShown) {
        case .install:
            revealPhonePanel()
        case .startPreview, .showPreview:
            showPhone()
        case .restartPreview:
            revealPhonePanel()
            Task { try? await Emulator.shared.reboot() }
        case .retryKeys:
            // (asks macOS for the keys again; Preview is started, or started again, to take them up)
            host.retryKeys()
            showPhone()
        case .none:
            break
        }
    }

    private func hidePhone() {
        previewRequested = false
        router.panel = false
        withAnimation(Violet.glide) { phonePanel = false }
    }

    /// the current chat: its words, and the builds that belong to it (a build names its chat; one that names none
    /// is the current chat's)
    private var current: ConversationState {
        var s = state
        let id = chats.currentID
        s.items = state.items.filter { item in
            guard case .build(let card) = item.kind, let chat = card.chat else { return true }
            return chat == id
        }
        if !missionTurns.isEmpty {
            let present = Set(s.items.map(\.id))
            s.items.append(contentsOf: missionTurns.filter { !present.contains($0.id) })
            s.items.sort { $0.at < $1.at }
        }
        s.mission = chats.mission.flatMap(Mission.named)
        return s
    }

    private var coexistingApps: (builders: [BuilderSummary], emptyState: YourAppsCatalog.EmptyState, isOfflineCached: Bool, canOpenOnPhone: Bool) {
        let isCoexisting = PreviewScreen.requested == nil && !host.saved.phones.isEmpty
        let emuTenant = isCoexisting ? host.emulatorTenant : nil
        let physPhone = isCoexisting ? host.physicalPhone : nil
        let physTenant = isCoexisting ? host.physicalTenant : nil
        let shownKey = isCoexisting ? host.shownPhone?.key : nil
        // (a build made before Preview connected is listed as Preview's from its start, not only once it has)
        let hasPreview = isCoexisting && (emuTenant != nil || host.hasEmulatorCapability)
        let emuInv = emuTenant?.phoneAppsInventory ?? .unpaired
        let physInv = physTenant?.phoneAppsInventory ?? .unpaired
        // a build you dismissed is not listed (its card stays in the chat)
        let gone = dismissed.keys
        let items = gone.isEmpty ? state.items : state.items.filter {
            guard case .build = $0.kind else { return true }
            return !gone.contains(DismissedBuilds.key($0))
        }
        let key = CoexistingAppsMemo.Key(
            isCoexisting: isCoexisting,
            shownKey: shownKey,
            emuKey: emuTenant?.phone?.key,
            hasPreview: hasPreview,
            physKey: physPhone?.key,
            physName: physPhone?.displayName,
            emuInventory: emuInv,
            physInventory: physInv,
            singleInventory: isCoexisting ? .unpaired : state.phoneApps,
            emuWorkspace: emuTenant?.workspace,
            physWorkspace: physTenant?.workspace,
            singleWorkspace: isCoexisting ? nil : state.appsWorkspace,
            builds: CoexistingAppsMemo.digest(items)
        )
        return coexistingMemo.resolve(key: key) {
            if isCoexisting {
                let (emuItems, physItems) = BuildHandOff.listedByDevice(
                    items, previewKey: emuTenant?.phone?.key, hasPreview: hasPreview,
                    phoneKey: physTenant == nil ? nil : physPhone?.key)
                let result = BuilderSummary.reconciledCoexisting(
                    emulatorItems: emuItems,
                    emulatorInventory: emuInv,
                    emulatorWorkspace: emuTenant?.workspace,
                    physicalPhone: physPhone,
                    physicalItems: physItems,
                    physicalInventory: physInv,
                    physicalWorkspace: physTenant?.workspace
                )
                let anyOffline = result.snapshot.emulatorOfflineCached || result.snapshot.physicalOfflineCached
                let anyCanOpen = emuInv.canOpenOnPhone || physInv.canOpenOnPhone
                return (result.builders, result.snapshot.emptyState, anyOffline, anyCanOpen)
            }
            let single = BuilderSummary.reconciled(from: items, inventory: state.phoneApps, workspace: state.appsWorkspace)
            return (single.builders, single.snapshot.emptyState, single.snapshot.isOfflineCached, single.snapshot.canOpenOnPhone)

        }
    }

    private func hasChat(_ current: ConversationState) -> Bool {
        !current.items.isEmpty
            || current.streaming != nil
            || current.live != nil
            || !current.heard.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func chatTitle(_ current: ConversationState) -> String {
        var firstUser: String?, firstAny: String?
        for item in current.items {
            guard case .message(let user, let text, _, _) = item.kind else { continue }
            if firstAny == nil { firstAny = text }
            if user { firstUser = text; break }
        }
        return DeviceCoexistence.unifiedChatRowTitle(
            currentTitleOverride: chats.currentTitleOverride,
            missionName: current.mission?.name,
            firstUserText: firstUser,
            firstAnyText: firstAny,
            heard: current.heard
        )
    }

    private func chatSubtitle(_ current: ConversationState) -> String {
        if let live = current.live, current.heard.isEmpty, current.streaming?.isEmpty != false {
            return AgentActivity.header(detail: live.detail, writing: false, planning: !live.plan.isEmpty)
        }
        return DeviceCoexistence.unifiedChatRowSubtitle(
            heard: current.heard,
            isReplying: current.streaming != nil || current.live != nil,
            hasMission: current.mission != nil
        )
    }

    /// Takes a build that failed or was stopped off the sidebar and Your apps, with the earlier tries at the same app
    /// it stands for (or the next of them would take its place).
    private func dismiss(_ b: BuilderSummary) {
        let ids = Set(b.stands + [b.rawID ?? b.id])
        let gone = state.items.filter {
            guard case .build(let card) = $0.kind, card.needsYou else { return false }
            return ids.contains($0.id)
        }
        withAnimation(Violet.spring) { dismissed.dismiss(gone) }
        // (a try that Try again took the place of has no card in the chat, and its folder goes with the others)
        if !gone.isEmpty { actions.forgetBuilds(ids.sorted()) }
    }

    /// What was written on a build's page goes to the chat, saying which app it is about; words that cannot go now
    /// wait in the composer.
    private func tell(_ text: String, about b: BuilderSummary) {
        let said = "\(text) (About: \(b.build.name))"
        if !actions.send(said) { draft.text = said }
        place = .current
    }

    private func openPairedApp(_ appName: String) {
        actions.openApp(appName, nil)
        if emulatorOnly { showPhone() }
    }

    private func openBuilderApp(_ b: BuilderSummary) {
        guard let pkg = b.build.appName else { return }
        switch b.origin {
        case .emulator:
            showPhone()
            host.openApp(on: .emulator(packageName: pkg))
        case .physical(let deviceID, _):
            host.openApp(on: .physical(deviceID: deviceID, packageName: pkg))
        }
    }

    /// The look, the key colour and the ground as one value. They are read as the views draw, so each
    /// part of the window is drawn again when it changes: all but Settings, which keeps its place, its scroll and
    /// its keyboard focus while you try things there, and redraws its own preview (LookBuilder.swift).
    private var stamp: String { "\(keyTone.rawValue)-\(theme.rawValue)" }

    // Sidebar (248) and Preview (340) must leave at least 420 points for chat.
    private func layout(_ current: ConversationState, _ catalog: CoexistingAppsMemo.Value) -> some View {
        HStack(spacing: 0) { shell(current, catalog) }
            .background(Violet.ground)
            .frame(minWidth: chatCollapsed ? (sidebarShown ? 588 : 340) : 760)
            .background(WindowChrome())
            .background(PreviewWindowFit(width: chatCollapsed ? (sidebarShown ? 588 : 340) : nil))
            .onGeometryChange(for: Bool.self) { $0.size.width >= 1008 } action: { wide in
                fitsBothPanels = wide
            }
    }

    var body: some View {
        // made once for each time the window is drawn: the current chat and the catalog of apps are each read in
        // several places below, and making either goes through every item of the conversation
        let current = self.current
        let catalog = coexistingApps
        layout(current, catalog)
        .preferredColorScheme(appearance.scheme)
        .environment(\.ringPlace, ringPlace)
        .environment(\.showPhone, showPhone)
        .environment(\.buildHandOff, handOff)
        // when your agent starts building, the phone opens on the right to watch it arrive
        .onChange(of: runningBuild(catalog.builders)?.id) { _, id in if id != nil && !phonePanel { preparePreview() } }
        .onAppear {
            place = start
            tab = startTab
            if workspace.chatHidden { preparePreview() }
            if start == .current, startTab == .agent, router.pending == nil,
               PreviewScreen.requested == nil, Snapshot.directory == nil,
               !onboarding.fixture.fresh {
                preparePreview()
            }
            if CommandLine.arguments.contains("--emulator") { phonePanel = true }
            go(router.pending)
        }
        .onChange(of: workspace.chatHidden) { _, hidden in
            if hidden { preparePreview() }
        }
        .onChange(of: router.pending) { _, request in go(request) }
        .onChange(of: phonePanel) { _, now in router.panel = now }
        // talking, you open an earlier chat: the talk goes with you, so what you say lands in the chat on screen
        .onChange(of: place) { _, now in
            if case .chat = now { workspace.setChatHidden(false) }
            guard case .chat(let id) = now, VoiceChat.shared.on, actions.reopen != nil,
                  let record = chats.chats.first(where: { $0.id == id }) else { return }
            VoiceChat.log("live: follows the opened chat \(id.uuidString.prefix(8))")
            VoiceChat.shared.end()
            resumeChat(record)
            if let session = MacLiveVoice.continuation(AppDelegate.shared) {
                VoiceChat.shared.start(continuing: session)
            }
        }
        .onChange(of: state.canCompose) { _, ready in
            if ready && !firstTurnFailed { sendFirstTurn() }
        }
        .onChange(of: actions.missionBlock == nil) { _, free in
            if free && !firstTurnFailed { sendFirstTurn() }
        }
        .alert("Couldn’t start this build again", isPresented: $retryProblem) {
            Button("OK", role: .cancel) {}
        } message: { Text("Ask for it again in its chat.") }
        .onReceive(NotificationCenter.default.publisher(for: Snapshot.show)) { note in
            guard onboarding.fixture.fresh, let scene = (note.object as? String).flatMap(OnboardingFixture.Scene.init),
                  let request = ShellRequest(scene: scene) else { return }
            go(request)
        }
        .onChange(of: Self.listed(catalog.builders)) { was, now in
            // the app whose page you are on left the list: when a new build of it took its place (a change was asked
            // for, or it is tried again) the page follows that build; otherwise back to the chat
            guard case .builder(let id) = place, !now.contains(where: { $0.id == id }) else { return }
            place = YourAppsCatalog.successor(of: id, was: was, now: now).map { .builder($0) } ?? .current
        }
        .onChange(of: showBuyViolet) { _, shown in
            if !shown && place == .buyViolet { place = .current }
        }
        .sheet(isPresented: $updater.showUpdateSheet) {
            UpdateSheet(updater: updater)
                .preferredColorScheme(appearance.scheme)
        }
        .githubShareSheet(scheme: appearance.scheme)
    }

    @ViewBuilder private func shell(_ current: ConversationState, _ catalog: CoexistingAppsMemo.Value) -> some View {
            if sidebarShown {
                Sidebar(chats: chats.chats, hasCurrent: hasChat(current),
                        currentTitle: chatTitle(current),
                        currentSubtitle: chatSubtitle(current),
                        currentMission: current.mission, builders: catalog.builders,
                        buildsProblem: host.tenants.values.compactMap(\.missionBuildError).first, dismiss: dismiss, place: $place,
                        newChat: newChat, hide: toggle,
                        rename: { chats.rename($0, to: $1) },
                        delete: { id in withAnimation(Violet.spring) { chats.delete(id); if place == .chat(id) { place = .current } } },
                        renameCurrent: { chats.renameCurrent(to: $0) },
                        deleteCurrent: deleteCurrent,
                        tab: $tab, updater: updater, showBuyViolet: showBuyViolet, openModels: { go(.models) })
                    .id(stamp)
                    .transition(.move(edge: .leading))
            }
            ZStack(alignment: .top) {
                Group {
                    switch tab {
                    case .agent:
                        if chatCollapsed { externalPreview }
                        else { content(current, catalog).id(place).id(place == .settings || place == .buyViolet ? "" : stamp) }
                    case .phone: phoneTab(catalog.builders).id(stamp)
                    }
                }
                .transition(.opacity)
                topBar.id(stamp)
            }
            // the conversation gives way when the phone opens beside it: the panel takes the window's right edge and
            // the conversation the room left, so nothing is ever pushed off the window
            .padding(.trailing, panelShown ? 340 : 0)
            // the room the panel leaves (or takes) changes on the panel's own glide, also when a tab hides it
            .animation(Violet.glide, value: panelShown)
            .frame(minWidth: 0, maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
            .overlay(alignment: .trailing) {
                // on Violet phone the phone is the page itself, so the panel slides away; back on Agent it slides in
                ZStack {
                    if panelShown {
                        PhonePanel(emulator: Emulator.shared, close: hidePhone, pair: { tab = .phone })
                            .id(stamp)
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                    }
                }
                .animation(Violet.glide, value: panelShown)
            }
            .animation(.easeOut(duration: 0.18), value: place)
            .animation(.easeOut(duration: 0.18), value: tab)
    }

    // MARK: the bar on top

    private var topBar: some View {
        topKeys
        .padding(.horizontal, 12)
        .frame(height: 52)
        // what scrolls up goes softly under the bar instead of running into it
        .background(alignment: .top) {
            ZStack {
                if Look.current != .studio { Rectangle().fill(.ultraThinMaterial) }
                LinearGradient(colors: [Violet.ground, Violet.ground.opacity(0.4)], startPoint: .top, endPoint: .bottom)
            }
            .mask(LinearGradient(stops: [.init(color: .black, location: 0), .init(color: .black, location: 0.45),
                                         .init(color: .clear, location: 1)], startPoint: .top, endPoint: .bottom))
            .frame(height: 62)
            .allowsHitTesting(false)
        }
        .animation(Violet.glide, value: sidebarShown)
    }

    private var topKeys: some View {
        HStack(spacing: 8) {
            if !sidebarShown {
                HStack(spacing: 6) {
                    Button(action: toggle) { Image(systemName: "sidebar.left") }.help("Show the sidebar  ⌃⌘S")
                        .keyboardShortcut("s", modifiers: [.command, .control])
                        .accessibilityIdentifier("sidebar.toggle.show")
                    Button(action: newChat) { Image(systemName: "square.and.pencil") }.help("New chat  ⌘N")
                        .keyboardShortcut("n", modifiers: .command)
                        .accessibilityIdentifier("topbar.new_chat")
                }
                .buttonStyle(RoundKey(dark: false, size: 30))
                .padding(.leading, 88)
                .transition(.opacity)
            }
            Spacer(minLength: 8)
            if tab == .agent && (place == .current || isChatPlace) {
                Button {
                    workspace.setChatHidden(!workspace.chatHidden)
                    if workspace.chatHidden { preparePreview() }
                } label: {
                    Label(chatCollapsed ? "Show chat" : "Hide chat", systemImage: "bubble.left")
                }
                .buttonStyle(GlassPill())
                .help(chatCollapsed ? "Show Violet chat  ⌃⌘C" : "Hide Violet chat  ⌃⌘C")
                .keyboardShortcut("c", modifiers: [.command, .control])
                .accessibilityIdentifier("topbar.chat_toggle")
            }
            // the phone beside the chat, opened and closed from here; the panel's own key closes it too
            if !chatCollapsed && tab == .agent && place != .settings && place != .buyViolet {
                Button { if panelShown { hidePhone() } else { showPhone() } } label: { Image(systemName: "iphone") }
                    .buttonStyle(PanelKey(on: panelShown))
                    .help(panelShown ? "Hide Preview" : "Show Preview")
                    .accessibilityLabel("Preview")
                    .accessibilityIdentifier("topbar.phone_panel_toggle")
                    .accessibilityAddTraits(panelShown ? .isSelected : [])
            }
        }
    }

    private var isChatPlace: Bool {
        if case .chat = place { return true }
        return false
    }

    @State private var showingQuickStart = false

    private var externalPreview: some View {
        VStack(spacing: 0) {
            PhonePanel(emulator: Emulator.shared,
                       close: { workspace.setChatHidden(false) },
                       pair: { tab = .phone })
                .frame(maxWidth: .infinity)
            if workspace.external {
                VStack(spacing: 10) {
                    Text(workspace.status)
                        .font(Violet.text(12.5))
                        .foregroundStyle(Violet.inkSoft)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("external.workspace.status")
                    HStack(spacing: 8) {
                        Button("Quick start") { showingQuickStart = true }
                            .popover(isPresented: $showingQuickStart) {
                                AgentHandoffButtons().padding(18)
                            }
                        if workspace.failed {
                            Button("Try again") { workspace.prepare() }
                                .accessibilityIdentifier("external.workspace.retry")
                        }
                        if workspace.ready {
                            Button("Show source") { workspace.reveal() }
                                .accessibilityIdentifier("external.workspace.reveal")
                        }
                    }
                    .buttonStyle(GlassPill())
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 14)
            }
        }
        .padding(.top, 52)
        .frame(maxWidth: .infinity, maxHeight: .infinity)

    }

    // MARK: places

    @ViewBuilder private func content(_ current: ConversationState, _ catalog: CoexistingAppsMemo.Value) -> some View {
        switch place {
        case .current:
            let since = chats.since
            let focusRequest = composerFocusRequest
            AgentScreen(state: current, actions: currentActions, draft: draft, newChat: newChat, takeOn: takeOn,
                        composerFocusRequest: composerFocusRequest, acceptsHexTranscript: { [selection = $place, focus = $composerFocusRequest, chatTab = $tab, chatStore = chats, workspace = workspace] in
                            selection.wrappedValue == .current && chatTab.wrappedValue == .agent
                                && chatStore.since == since && focus.wrappedValue == focusRequest && !workspace.chatHidden
                        }, phones: host.saved.phones, requestMissions: showMissions)
                // a new chat is a new page: it appears, nothing slides across
                .id(chats.since)
                .transition(.opacity)
                .safeAreaInset(edge: .top) {
                    if let request = waitingForAgent {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(request.title).font(Violet.text(15).weight(.medium))
                                Text(FirstTurnBanner.says(blocked: missionBlock(request)?.reason, failed: firstTurnFailed,
                                                          canCompose: state.canCompose, hint: state.composeHint))
                                    .font(Violet.text(13)).foregroundStyle(Violet.inkSoft)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                            if let block = missionBlock(request), state.canCompose {
                                // (no key when none would change it: the sentence stands alone)
                                if let fix = block.fix { Button(fix.label, action: fix.run).buttonStyle(Pill(kind: .dark)) }
                            } else if let fix = actions.fix {
                                Button(fix.label, action: fix.run).buttonStyle(Pill(kind: .dark))
                            } else if state.canCompose {
                                Button("Try again", action: sendFirstTurn).buttonStyle(Pill(kind: .dark))
                            }
                            Button("Cancel", action: newChat).buttonStyle(Pill())
                        }
                        .padding(16).background(Violet.raised, in: RoundedRectangle(cornerRadius: 16))
                        .frame(maxWidth: Violet.column).padding(.horizontal, 24).padding(.top, 58)
                    } else if onboarding.record.showsConnectBanner(pairedHandsets: host.saved.phones.filter { !$0.isEmulator }.count) {
                        ConnectVioletBanner(connect: { tab = .phone }, close: {
                            withAnimation(Violet.spring) { onboarding.dismissConnectBanner() }
                        })
                        .frame(maxWidth: Violet.column).padding(.horizontal, 24).padding(.top, 58)
                    }
                }
        case .chat(let id):
            if let record = chats.chats.first(where: { $0.id == id }) {
                if actions.reopen != nil {
                    // an earlier chat you can write in: your message takes it up again, where it left off
                    AgentScreen(state: writable(record), actions: takingUp(record), draft: draft, newChat: newChat,
                                takeOn: takeOn, acceptsHexTranscript: { [selection = $place, chatTab = $tab, workspace = workspace] in
                                    selection.wrappedValue == .chat(id) && chatTab.wrappedValue == .agent && !workspace.chatHidden
                                }, phones: host.saved.phones, requestMissions: { question, category in
                        let previous = record.lines.last?.lineID.flatMap { MissionPage(id: $0) }
                        resumeChat(record)
                        showMissions(question, category, after: previous)
                    })
                    .id(id)
                } else {
                    AgentScreen(state: earlier(record), actions: ConversationActions(), draft: .unused, newChat: newChat, takeOn: takeOn,
                                phones: host.saved.phones)
                    .id(id)
                }
            }
        case .missions:
            MissionsPage(takeOn: takeOn)
        case .apps:
            AppsPage(builders: catalog.builders,
                     emptyState: catalog.emptyState,
                     isOfflineCached: catalog.isOfflineCached,
                     canOpenOnPhone: catalog.canOpenOnPhone,
                     phoneName: phone?.name ?? state.phoneName,
                     physicalVioletName: host.physicalPhone?.displayName,
                     open: { place = .builder($0) },
                     openApp: { openPairedApp($0) },
                     openBuilderApp: { openBuilderApp($0) },
                     studioWorkspace: host.emulatorTenant?.studioWorkspaceURL,
                     newApp: { begin(.newApp) }, missions: { place = .missions })
        case .buyViolet:
            BuyVioletPage(openVioletTab: { tab = .phone })
        case .settings:
            SettingsPage(keyTone: $keyTone, appearance: $appearance, ringPlace: $ringPlace,
                         theme: $theme, stamp: stamp, updater: updater,
                         openUpdate: updater.beginInstallFromSidebar)
        case .builder(let id):
            if let b = catalog.builders.first(where: { $0.id == id }) {
                let rawID = b.rawID ?? b.id
                BuilderView(builder: b,
                            canOpenOnPhone: b.canOpen,
                            phoneName: b.origin.displayLabel,
                            openOnPhone: b.build.appName != nil ? { openBuilderApp(b) } : nil,
                            studioWorkspace: host.emulatorTenant?.studioWorkspaceURL,
                            canSendToViolet: b.origin.isEmulator && b.build.installed && b.build.appName != nil && host.physicalPhone != nil,
                            stop: { actions.stopBuild(rawID) },
                            retry: {
                                _ = retry(rawID)
                            },
                            share: { GitHubShares.shared.ask(b.build) },
                            tell: { tell($0, about: b) },
                            dismiss: { dismiss(b); place = .current })
            }
        }
    }

    /// Violet tab: always shows the physical Violet phone (including offline status when paired),
    /// showing a pairing QR only when no physical Violet is saved.
    private func phoneTab(_ builders: [BuilderSummary]) -> some View {
        ScrollView {
            if host.requiresPhysicalPhoneSelection {
                PhysicalPhoneSelection(host: host, pair: pair)
                    .padding(.top, 100)
                    .padding(.horizontal, 40)
                    .padding(.bottom, 40)
            } else {
                switch host.violetTabState {
            case .unpairedShowQR:
                VStack(spacing: 22) {
                    PairingGuide(host: AppDelegate.shared, preview: PreviewScreen.requested != nil || onboarding.fixture.fresh)
                    // no phone in the hand: the emulator on this Mac is one, and builds go to it
                    UnpairedEmulatorHintButton { go(.emulator) }
                }
                .padding(.top, 110)
                .padding(.bottom, 60)
                .padding(.horizontal, 40)
            case .pairedPhysical(let physical, let online):
                pairedPhysicalPhone(physical, online: online, builders: builders)
                }
            }
        }
        .scrollIndicators(.never)
        .background(Violet.ground)
    }

    /// the phone paired is the emulator on this Mac, not a phone in your hand
    private var emulatorOnly: Bool { host.shownPhone?.isEmulator == true }

    private func pairedPhysicalPhone(_ physical: PairedPhone, online: Bool, builders: [BuilderSummary]) -> some View {
            HStack(alignment: .top, spacing: 48) {
                PairedPhoneEmulatorScreen()
                    .frame(width: 290, height: 620)
                VStack(alignment: .leading, spacing: 0) {
                    Text(physical.displayName).font(Violet.display(34)).tracking(-0.34).foregroundStyle(Violet.ink)
                    HStack(spacing: 8) {
                        Circle().fill(online ? Violet.ink : Violet.inkFaint).frame(width: 7, height: 7)
                        Text(online ? "Connected" : "Offline").font(Violet.text(14)).foregroundStyle(Violet.inkSoft)
                            .accessibilityIdentifier("violet_tab.physical.status")
                    }
                    .padding(.top, 8)
                    Text("Your paired Violet. Preview on this Mac follows its Home screen.")
                        .font(Violet.text(14.5)).foregroundStyle(Violet.inkSoft).lineSpacing(3)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 14)
                    PairedPhoneEmulatorButton()
                        .padding(.top, 18)
                    section("On it") {
                        let made = builders.filter { $0.origin.isPhysical && $0.build.status == .done }
                        if made.isEmpty {
                            Text("Nothing sent to \(physical.displayName) yet. Build in the emulator, then choose Send to Violet.").font(Violet.text(13.5)).foregroundStyle(Violet.inkSoft)
                        } else {
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 64), spacing: 14, alignment: .leading)], alignment: .leading, spacing: 14) {
                                ForEach(made) { b in
                                    Button { place = .builder(b.id); tab = .agent } label: {
                                        VStack(spacing: 6) {
                                            Text(String(b.build.name.prefix(1))).font(Violet.display(24)).foregroundStyle(Violet.onChosenTile)
                                                .frame(width: 52, height: 52)
                                                .background(RoundedRectangle(cornerRadius: 13, style: .continuous).fill(Violet.chosenTile))
                                            Text(b.build.name).font(Violet.text(11.5)).foregroundStyle(Violet.inkSoft).lineLimit(1)
                                        }
                                        .frame(width: 64)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                    section("Connection") {
                        if let physTenant = host.physicalTenant {
                            PhoneDetails(model: physTenant, phone: physical, pair: pair)
                        } else {
                            phonePage
                        }
                    }
                    section("Shield") {
                        Text("Rules on the phone say what each app may touch; a model on this Mac watches what apps do and tells you when something is off.")
                            .font(Violet.text(13.5)).foregroundStyle(Violet.inkSoft).lineSpacing(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: 440, alignment: .leading)
            }
            .padding(.top, 84)
            .padding(.bottom, 40)
            .padding(.horizontal, 40)
            .frame(maxWidth: .infinity)
    }

    private var statusLine: String {
        if let phone { return phone.online ? "Connected · \(phone.state)" : "Not connected" }
        switch Emulator.shared.state {
        case .running: return "Not paired · the emulator is running"
        case .starting: return "Not paired · the emulator is starting"
        default: return "Not paired yet"
        }
    }

    private func section<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(Violet.text(12).weight(.medium)).foregroundStyle(Violet.inkSoft)
            content()
        }
        .padding(.top, 30)
    }

    private func toggle() {
        let show = !sidebarShown
        withAnimation(Violet.glide) {
            if !fitsBothPanels && !chatCollapsed { previewRequested = false }
            sidebar = show
        }
    }

    /// Goes where something outside the shell asked (setup ending, the sidebar's models item, a fix under the chat).
    private func go(_ request: ShellRequest?) {
        guard let request else { return }
        DispatchQueue.main.async { if router.pending == request { router.pending = nil } }
        switch request {
        case .violetTab: tab = .phone
        case .models:
            router.openModels = true
            router.modelsAsked += 1
            place = .settings
            tab = .agent
        case .missions: place = .missions; tab = .agent
        case .home: place = .current; tab = .agent
        case .emulator:
            // the emulator pairs itself, which it cannot do while a code for a phone is up
            AppDelegate.shared.cancelCode()
            place = .current
            tab = .agent
            showPhone()
        }
    }

    private func showMissions(_ question: String, _ category: MissionQuery) {
        showMissions(question, category, after: current.items.last.flatMap { MissionPage(id: $0.id) })
    }

    private func showMissions(_ question: String, _ category: MissionQuery, after previous: MissionPage?) {
        waitingForAgent = nil
        let now = max(Date(), (current.items.last?.at ?? chats.since).addingTimeInterval(0.001))
        let key = UUID().uuidString
        let choices = MissionCatalog.shared.choices(category)
        let page = previous.flatMap { $0.category == category ? $0.page + 1 : nil } ?? 0
        let result = MissionPage(category: category, page: page % MissionPage.pageCount(choices.count))
        let names = choices.dropFirst(result.offset(in: choices.count)).prefix(MissionPage.size).map { "\($0.name) · \($0.points) pt" }
        let lines = [(id: "catalog-question/" + key, user: true, text: question),
                     (id: result.id(key), user: false, text: (["Open missions"] + names).joined(separator: "\n"))]
        if let add = actions.addLines {
            // lines of the current chat: kept with it, and told to the model with the next message
            add(lines)
        } else {
            for (i, line) in lines.enumerated() {
                missionTurns.append(ConversationItem(id: line.id, at: now.addingTimeInterval(Double(i) * 0.0001),
                                                     kind: .message(user: line.user, text: line.text, linkURL: nil, linkLabel: nil)))
            }
        }
    }

    private var currentActions: ConversationActions {
        var result = actions
        result.retryBuild = retry
        return result
    }

    private func retry(_ id: String) -> Bool {
        guard actions.retryBuild(id) else { retryProblem = true; return false }
        place = .current
        tab = .agent
        return true
    }

    private func takeOn(_ m: Mission) {
        // (the catalog is kept between passes: asking for it here does not go through the chat again)
        if m.kind == .apps, let active = coexistingApps.builders.first(where: {
            $0.origin.isEmulator && $0.build.title == m.appTitle &&
                ($0.build.status == .running || $0.build.status == .queued)
        }) {
            place = .builder(active.id)
            return
        }
        begin(.mission(m))
    }

    /// New app was pressed before, and the chat it started holds nothing of the owner's own yet.
    private var newAppChatUntouched: Bool {
        if case .newApp? = waitingForAgent { return true }
        guard chats.mission == nil else { return false }
        var said: [String] = [], made = false
        for item in current.items {
            switch item.kind {
            case .message(let user, let text, _, _): if user { said.append(text) }
            case .build, .proposal, .approval: made = true
            default: break
            }
        }
        return NewAppChat.untouched(said: said, made: made)
    }

    private func begin(_ turn: FirstTurn) {
        if case .newApp = turn, newAppChatUntouched {
            // pressed again with nothing said since: that chat is the one to write in, not another with the same name
            place = .current
            tab = .agent
            composerFocusRequest += 1
            sendFirstTurn()
            return
        }
        newChat()
        if case .mission(let m) = turn { chats.takeOn(m.id, missionTitle: m.name) }
        waitingForAgent = turn
        sendFirstTurn()
    }

    /// why this first turn cannot start here, when it is a mission and missions cannot
    private func missionBlock(_ turn: FirstTurn) -> (reason: String, fix: (label: String, run: () -> Void)?)? {
        if case .mission = turn { return actions.missionBlock }
        return nil
    }

    private func sendFirstTurn() {
        guard let turn = waitingForAgent, state.canCompose else { return }
        // a mission that cannot be started here (Inkling answers, and only talks) waits under its banner, which
        // says why; it starts by itself when that changes
        if case .mission = turn, actions.missionBlock != nil { return }
        waitingForAgent = nil
        let started: Bool
        switch turn {
        case .newApp:
            started = actions.send(NewAppChat.ask)
        case .mission(let m):
            if m.kind == .apps, !m.openEnded, let launch = actions.startAppMission {
                started = launch(m)
                if started { preparePreview() }
            } else if m.kind != .apps, let plan = actions.startSystemMission {
                started = plan(m)
            } else {
                started = actions.send(m.brief)
            }
        }
        firstTurnFailed = !started
        if !started { waitingForAgent = turn }
    }

    private func writable(_ record: ChatRecord) -> ConversationState {
        var s = earlier(record)
        s.readOnly = false
        s.canCompose = true
        s.chatGPT = current.chatGPT
        // a message sent here takes the chat up again, and is answered by this chat's own model: the key says
        // which (with no models it read a greyed "Violet")
        let local = host.answersLocally(chatsModel: chats.file(record.id.uuidString.lowercased())?.model)
        var models = state.models.map { m -> ModelChoice in
            var m = m
            m.selected = (m.id == "local") == local
            return m
        }
        if local, !models.contains(where: { $0.id == "local" }) {
            models.append(ModelChoice(id: "local", name: "Inkling", line: "On this Mac", selected: true))
        }
        s.models = models
        // (Inkling answers it: ChatGPT's models and thinking are not this chat's)
        s.modelOptions = local ? nil : state.modelOptions
        s.thinking = local ? nil : state.thinking
        if local { s.chatGPT = nil }
        return s
    }

    /// An earlier chat as it was kept: its words, and its builds (each card names its chat).
    private func earlier(_ record: ChatRecord) -> ConversationState {
        var s = record.state
        let id = record.id.uuidString.lowercased()
        let builds = state.items.filter { if case .build(let card) = $0.kind { return card.chat == id } else { return false } }
        guard !builds.isEmpty else { return s }
        s.items = (s.items + builds).sorted { $0.at < $1.at }
        return s
    }

    /// An earlier chat becomes the current one: the engine holds its words, and its model answers.
    private func resumeChat(_ record: ChatRecord) {
        waitingForAgent = nil
        missionTurns.removeAll()
        actions.reopen?(record.id)
        place = .current
    }

    /// Every key of an earlier chat's page that acts on the chat takes it up first, so it acts on this chat: its
    /// folder, its model, its cards (not the chat that was current).
    private func takingUp(_ record: ChatRecord) -> ConversationActions {
        var a = actions
        let resume = { resumeChat(record) }
        // (Try again on a card in an earlier chat says so when it cannot start, as in the current one)
        a.retryBuild = { id in resume(); return retry(id) }
        // live voice started here talks in this chat, not in the one the engine last held
        a.takeUp = resume
        // a file added here is copied into this chat's own folder, when this chat's model reads files
        let attachNow = actions.attachNow
        let local = host.answersLocally(chatsModel: chats.file(record.id.uuidString.lowercased())?.model)
        a.attach = local ? nil : { urls in resume(); return attachNow(urls) }
        // a model picked here is this chat's
        let pick = actions.pickModel
        a.pickModel = { id in resume(); pick(id) }
        a.send = { text in resume(); return actions.send(text) }
        a.queue = { text in resume(); actions.queue(text) }
        if let sendImages = actions.sendImages {
            a.sendImages = { text, images in
                resume()
                return sendImages(text, images)
            }
            a.queueImages = { text, images in
                resume()
                actions.queueImages?(text, images)
            }
        }
        return a
    }

    private func newChat() {
        workspace.setChatHidden(false)
        waitingForAgent = nil
        firstTurnFailed = false
        missionTurns.removeAll()
        // (the engine ends its reply and tells the store: the chat that was current is kept there)
        actions.newChat()
        draft.text = ""
        place = .current
        tab = .agent
        composerFocusRequest += 1
        // every new chat has Preview beside it, started if it is not running
        if FirstPage.newChatOpensPreview(madeUp: PreviewScreen.requested != nil || Snapshot.directory != nil) { showPhone() }
    }

    private func deleteCurrent() {
        waitingForAgent = nil
        withAnimation(Violet.spring) {
            chats.deleteCurrent()
            actions.newChat()
            draft.text = ""
            place = .current
            tab = .agent
            composerFocusRequest += 1
        }
    }
}

struct Sidebar: View {
    /// ready to install, or why not: a row of a build that waits says it in the words of this one decision
    @Environment(\.buildHandOff) private var handOff
    private enum RenameTarget {
        case current
        case saved(ChatRecord)
    }

    let chats: [ChatRecord]
    let hasCurrent: Bool
    let currentTitle: String
    var currentSubtitle: String = "Now"
    var currentMission: Mission? = nil
    let builders: [BuilderSummary]
    /// The saved builds could not all be read, or saved.
    var buildsProblem: String? = nil
    /// takes a build that needs you off the lists
    var dismiss: (BuilderSummary) -> Void = { _ in }
    @Binding var place: AgentPlace
    let newChat: () -> Void
    let hide: () -> Void
    let rename: (UUID, String) -> Void
    let delete: (UUID) -> Void
    var renameCurrent: (String) -> Void = { _ in }
    var deleteCurrent: () -> Void = {}
    @Binding var tab: ShellTab
    @ObservedObject var updater: AppUpdater = .shared
    var showBuyViolet: Bool = false
    var openModels: () -> Void = {}
    @State private var renaming: RenameTarget?
    @State private var newTitle = ""
    @State private var hiddenHistory: VerticalEdge.Set = []
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // the window's own buttons sit at the left of this row
            HStack {
                Spacer()
                Button(action: hide) { Image(systemName: "sidebar.left") }
                    .buttonStyle(RoundKey(dark: false, size: 28))
                    .help("Hide the sidebar  ⌃⌘S")
                    .keyboardShortcut("s", modifiers: [.command, .control])
                    .accessibilityIdentifier("sidebar.toggle.hide")
            }
            .frame(height: 52)
            row(selected: false, action: newChat) {
                Image(systemName: "square.and.pencil").font(.system(size: 13)).frame(width: 16)
                Text("New chat")
            }
            .keyboardShortcut("n", modifiers: .command)
            .accessibilityIdentifier("sidebar.nav.chat")
            .help("Start a new chat  ⌘N")
            row(selected: place == .missions, action: { place = .missions }) {
                Image(systemName: "flag").font(.system(size: 12.5)).frame(width: 16)
                Text("Missions")
            }
            .accessibilityIdentifier("sidebar.nav.missions")
            row(selected: place == .apps, action: { place = .apps }) {
                Image(systemName: "square.grid.2x2").font(.system(size: 12.5)).frame(width: 16)
                Text("Your apps")
                Spacer(minLength: 4)
                if !builders.isEmpty {
                    Text("\(builders.count)").font(Violet.text(12).monospacedDigit()).foregroundStyle(Violet.inkFaint)
                }
            }
            .accessibilityIdentifier("sidebar.nav.apps")
            // Reserve space for history even on a short window with a long build queue.
            GeometryReader { space in
                VStack(alignment: .leading, spacing: 0) {
                    activeBuilds(height: space.size.height)
                    Text("Chats")
                        .font(Violet.text(12).weight(.medium)).foregroundStyle(Violet.inkSoft)
                        .frame(height: 24).padding(.leading, 12).padding(.top, 12)
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("sidebar.chats_heading")
                    ScrollView {
                        chatHistory
                    }
                    .scrollIndicators(.never)
                    .contentMargins(.vertical, 6, for: .scrollContent)
                    .onScrollGeometryChange(for: VerticalEdge.Set.self) { geometry in
                        var clipped: VerticalEdge.Set = []
                        // SwiftUI reports -topInset at the start. Compare in content coordinates.
                        let offset = geometry.contentOffset.y + geometry.contentInsets.top
                        if offset > 1 { clipped.insert(.top) }
                        if offset + geometry.containerSize.height < geometry.contentSize.height - 1 {
                            clipped.insert(.bottom)
                        }
                        return clipped
                    } action: { _, edges in hiddenHistory = edges }
                    .overlay(alignment: .top) { historyEdge(.top) }
                    .overlay(alignment: .bottom) { historyEdge(.bottom) }
                    .padding(.bottom, 6)
                    .accessibilityIdentifier("sidebar.chat_history")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .frame(width: space.size.width, height: space.size.height, alignment: .top)
            }
            SidebarUpdateItem(updater: updater)
            // the local models while they arrive, and once when local chat is ready; it opens Settings → Models
            SidebarModelsItem(host: AppDelegate.shared, onboarding: AppDelegate.shared.onboarding, open: openModels)
            row(selected: true, destination: .phone, action: {}) {
                Image(systemName: "iphone").font(.system(size: 13)).frame(width: 16)
                Text("Violet")
            }
            .accessibilityIdentifier("sidebar.nav.violet_tab")
            if showBuyViolet {
                row(selected: place == .buyViolet, action: { place = .buyViolet }) {
                    Image(systemName: "bag").font(.system(size: 13)).frame(width: 16)
                    Text("Shop")
                }
                .transition(.opacity)
            }
            row(selected: place == .settings, action: { place = .settings }) {
                Image(systemName: "gearshape").font(.system(size: 13)).frame(width: 16)
                Text("Settings")
            }
            .accessibilityIdentifier("sidebar.nav.settings")
        }
        .padding(.horizontal, 10)
        // Violet and Settings close the sidebar: the same rows as the rest, the side's own margin under them
        .padding(.bottom, 10)
        .frame(width: 248)
        .frame(maxHeight: .infinity, alignment: .top)
        .background(Violet.side)
        .overlay(alignment: .trailing) { Rectangle().fill(Violet.line).frame(width: 1) }
        .alert("Rename chat", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $newTitle)
            Button("Rename") {
                switch renaming {
                case .current:
                    renameCurrent(newTitle)
                case .saved(let chat):
                    rename(chat.id, newTitle)
                case nil:
                    break
                }
                renaming = nil
            }
            Button("Cancel", role: .cancel) { renaming = nil }
        }
    }

    /// The builds with a row of their own: the ones waiting or running, the ones checked and waiting for Preview,
    /// then the apps that need you, newest first. (A build you stopped yourself waits on its page, not here.)
    private var standing: [BuilderSummary] {
        YourAppsCatalog.pinned(builders, status: {
            switch $0.build.status {
            case .queued: return .queued
            case .running: return .running
            case .done: return .done
            case .failed: return .failed
            case .stopped: return .stopped
            }
        }, waits: { $0.build.waitsToInstall })
    }

    // Pinned jobs stay outside the chat scroller: a row for each app (not for each try at it). In a short window
    // use the compact row before falling back to a link to all the jobs in Your apps.
    @ViewBuilder private func activeBuilds(height: CGFloat) -> some View {
        let jobs = standing
        let limit = PinnedBuildLayout(height: Double(height), count: jobs.count, hasProblem: buildsProblem != nil)
        ForEach(jobs.prefix(limit.visible)) { b in
            row(selected: place == .builder(b.id), action: { place = .builder(b.id) }) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Text(b.build.name).lineLimit(1)
                        Spacer(minLength: 6)
                        BuilderGlyph(status: b.build.status)
                    }
                    if !limit.compact && (b.build.status == .running || b.build.status == .queued) {
                        BuildProgress(position: b.build.position)
                        Text(b.stage).font(Violet.text(11.5)).lineLimit(1).foregroundStyle(Violet.inkFaint)
                    } else if !limit.compact && b.build.waitsToInstall {
                        // checked, and not installed yet: said in the words of the hand-off decision
                        Text(handOff.stage(b)).font(Violet.text(11.5)).lineLimit(1).foregroundStyle(Violet.inkFaint)
                    } else if !limit.compact && b.tries > 1 {
                        Text("\(b.tries) tries").font(Violet.text(11.5)).foregroundStyle(Violet.inkFaint)
                    }
                }
                .padding(.leading, 26)
            }
            .accessibilityIdentifier("sidebar.builder.\(b.id)")
            .accessibilityValue(handOff.stage(b) + (b.tries > 1 ? ", \(b.tries) tries" : ""))
            .help("\(b.build.name) · \(handOff.stage(b))")
            .contextMenu {
                if b.build.needsYou { Button("Dismiss") { dismiss(b) } }
            }
        }
        if limit.visible < jobs.count {
            row(selected: false, action: { place = .apps }) {
                Text("View all builds (\(jobs.count))").font(Violet.text(12.5))
                Spacer(minLength: 4)
                Image(systemName: "chevron.right").font(.system(size: 10))
            }
            .padding(.leading, 26)
            .accessibilityIdentifier("sidebar.all_builds")
        }
        if let buildsProblem {
            Text(buildsProblem).font(Violet.text(11.5)).foregroundStyle(Violet.inkSoft)
                .lineLimit(2).help(buildsProblem)
                .padding(.leading, 38).padding(.trailing, 12).padding(.vertical, 4)
                .accessibilityIdentifier("sidebar.builds_problem")
        }
    }

    // Blur only the content moving under the heading and footer. Full rows stay
    // sharp at rest, including the first and last row of a short history.
    @ViewBuilder private func historyEdge(_ edge: VerticalEdge) -> some View {
        if hiddenHistory.contains(edge == .top ? .top : .bottom) {
            ZStack {
                if !reduceTransparency { Rectangle().fill(.ultraThinMaterial).opacity(0.38) }
                LinearGradient(colors: [Violet.side, Violet.side.opacity(0.8), Violet.side.opacity(0)],
                               startPoint: edge == .top ? .top : .bottom,
                               endPoint: edge == .top ? .bottom : .top)
            }
            .frame(height: 22)
            .mask(LinearGradient(colors: [.black, .black.opacity(0.76), .clear],
                                 startPoint: edge == .top ? .top : .bottom,
                                 endPoint: edge == .top ? .bottom : .top))
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    private var chatHistory: some View {
        LazyVStack(alignment: .leading, spacing: 2) {
            if hasCurrent {
                row(selected: place == .current, action: { place = .current }) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(currentTitle).lineLimit(1)
                        Text(currentSubtitle).font(Violet.text(11.5)).foregroundStyle(Violet.inkFaint)
                    }
                    Spacer(minLength: 0)
                    if currentMission != nil { Image(systemName: "flag").font(.system(size: 10.5)).foregroundStyle(Violet.inkSoft) }
                }
                .accessibilityIdentifier("sidebar.chat.current")
                .contextMenu {
                    Button("Rename") { newTitle = currentTitle; renaming = .current }
                    Button("Delete chat", role: .destructive) { deleteCurrent() }
                }
            }
            ForEach(chats) { chat in
                row(selected: place == .chat(chat.id), action: { place = .chat(chat.id) }) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(chat.title).lineLimit(1)
                        Text((chat.mission != nil ? "Mission · " : "") + chat.ended.formatted(.relative(presentation: .named)))
                            .font(Violet.text(11.5)).foregroundStyle(Violet.inkFaint)
                    }
                    Spacer(minLength: 0)
                    if chat.mission != nil { Image(systemName: "flag").font(.system(size: 10.5)).foregroundStyle(Violet.inkSoft) }
                }
                .accessibilityIdentifier("sidebar.chat.\(chat.id.uuidString)")
                .contextMenu {
                    Button("Rename") { newTitle = chat.title; renaming = .saved(chat) }
                    Button("Delete chat", role: .destructive) { delete(chat.id) }
                }
            }
        }
    }

    /// Only the active destination carries the selection tint.
    private func row<Label: View>(selected: Bool, destination: ShellTab = .agent, action: @escaping () -> Void, @ViewBuilder label: () -> Label) -> some View {
        Button {
            // the place changes at once: the fill turns on where you clicked, nothing slides
            action()
            tab = destination
        } label: {
            HStack(spacing: 10) { label() }
                // moves as one when rows above it come or go
                .geometryGroup()
                .font(Violet.text(13.5))
                .foregroundStyle(Violet.ink)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background {
                    if selected && tab == destination {
                        RoundedRectangle(cornerRadius: 11, style: .continuous).fill(Violet.fillSelected)
                    }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(SidebarRow())
        .accessibilityAddTraits(selected && tab == destination ? .isSelected : [])
    }
}

/// The round key for a panel beside the page: as the bar's other keys at rest, darker and in ink while its panel is open.
private struct PanelKey: ButtonStyle {
    let on: Bool
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(on ? Violet.ink : Violet.inkSoft)
            .frame(width: 30, height: 30)
            .background(Violet.round.fill(on ? Violet.fillSelected : Violet.fill))
            .contentShape(Violet.round)
            .scaleEffect(configuration.isPressed ? 0.94 : 1)
            .animation(Violet.press, value: configuration.isPressed)
    }
}

/// A list row: nothing at rest, a fill under the pointer, 0.98 when pressed.
struct SidebarRow: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { RowBody(configuration: configuration) }
    private struct RowBody: View {
        let configuration: Configuration
        @State private var hover = false
        var body: some View {
            configuration.label
                // the hover's animation on the tint alone, never on the row's words
                .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(hover ? (Look.current == .studio ? Violet.hoverTint : Violet.fill) : .clear)
                    .animation(Violet.hover, value: hover))
                .scaleEffect(configuration.isPressed ? 0.98 : 1)
                .animation(Violet.press, value: configuration.isPressed)
                .onHover { hover = $0 }
        }
    }
}

/// A row that is a key: a fill at rest, a stronger one under the pointer.
struct FilledRow: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { RowBody(configuration: configuration) }
    private struct RowBody: View {
        let configuration: Configuration
        @State private var hover = false
        var body: some View {
            configuration.label
                .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(hover ? Violet.fillHover : Violet.fill)
                    .animation(Violet.hover, value: hover))
                .scaleEffect(configuration.isPressed ? 0.98 : 1)
                .animation(Violet.press, value: configuration.isPressed)
                .onHover { hover = $0 }
        }
    }
}

/// How far a build has come, from what you said to on your phone: a thin bar that fills as it goes.
struct BuildProgress: View {
    let position: Double
    var body: some View {
        GeometryReader { g in
            Capsule().fill(Violet.fill).overlay(alignment: .leading) {
                Capsule().fill(Violet.live).frame(width: max(4, g.size.width * min(max(position, 0.3), 4.6) / 4.6))
            }
        }
        .frame(height: 3)
        .animation(Violet.glide, value: position)
    }
}

/// A builder's state: the ring's comet while it runs, a check when done, a dot when it needs you.
struct BuilderGlyph: View {
    let status: BuildCardState.Status
    var body: some View {
        switch status {
        case .running, .queued: AgentRing(mode: .build).frame(width: 20, height: 20)
        case .done: Image(systemName: "checkmark").font(.system(size: 10, weight: .semibold)).foregroundStyle(Violet.inkSoft).frame(width: 20)
        case .failed:
            Text("Needs you").font(Violet.text(11))
                .foregroundStyle(Look.current == .studio ? Violet.ink : Violet.onLive)
                .padding(.horizontal, 7).frame(height: 18)
                .background(Violet.pill.fill(Look.current == .studio ? Violet.chosenTile : Violet.live))
        case .stopped: Image(systemName: "pause").font(.system(size: 9, weight: .semibold)).foregroundStyle(Violet.inkFaint).frame(width: 20)
        }
    }
}

private struct RingPlaceKey: EnvironmentKey { static let defaultValue = RingPlace.above }
extension EnvironmentValues {
    var ringPlace: RingPlace {
        get { self[RingPlaceKey.self] }
        set { self[RingPlaceKey.self] = newValue }
    }
}

/// Violet's settings: the look, the talk key's colour, light or dark, and where the ring stands.
private struct SettingsPage: View {
    @Binding var keyTone: KeyTone
    @Binding var appearance: Appearance
    @Binding var ringPlace: RingPlace
    @Binding var theme: Theme
    /// changes with the look, the key colour and the ground (AgentShell.stamp)
    let stamp: String
    @ObservedObject var updater: AppUpdater = .shared
    let openUpdate: () -> Void

    private enum Section: String, CaseIterable {
        case look = "Look"
        case models = "Models"
        case updates = "Updates"
    }

    @State private var section: Section = (PreviewScreen.requested == .models || ProcessInfo.processInfo.environment["VIOLET_SETTINGS_SECTION"] == "models" || ShellRouter.shared.openModels) ? .models : .look
    @ObservedObject private var router = ShellRouter.shared

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Settings")
                    .font(Violet.text(12).weight(.medium))
                    .foregroundStyle(Violet.inkSoft)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 4)
                    .accessibilityAddTraits(.isHeader)
                ForEach(Section.allCases, id: \.self) { item in
                    Button { section = item } label: {
                        Text(item.rawValue)
                            .font(Violet.text(13.5))
                            .foregroundStyle(Violet.ink)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background {
                                if section == item {
                                    RoundedRectangle(cornerRadius: 11).fill(Violet.fillSelected)
                                }
                            }
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(SidebarRow())
                    .accessibilityIdentifier("settings.section.\(item.rawValue.lowercased())")
                    .accessibilityAddTraits(section == item ? .isSelected : [])
                }
            }
            .padding(.horizontal, 10)
            .padding(.top, 72)
            .frame(width: 148)
            .frame(maxHeight: .infinity, alignment: .top)
            .background(Violet.side)
            .overlay(alignment: .trailing) { Rectangle().fill(Violet.line).frame(width: 1) }

            if section == .look {
                // the look is a builder with a page of its own: a live preview and the choices (LookBuilder.swift)
                LookBuilder(theme: $theme, keyTone: $keyTone,
                            appearance: $appearance, ringPlace: $ringPlace, stamp: stamp)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: section == .models ? 26 : 22) {
                        Text(section.rawValue)
                            .font(Violet.display(34)).tracking(-0.34).foregroundStyle(Violet.ink)
                            .accessibilityAddTraits(.isHeader)
                        if section == .models {
                            // under the title, before anything can be installed: does this Mac run them
                            ModelsGuidanceLine(host: AppDelegate.shared).padding(.top, -14)
                            cloudModels
                            localModels
                        } else {
                            UpdateSettingsSection(updater: updater, onOpenUpdate: openUpdate)
                        }
                    }
                    .padding(.top, 72)
                    .padding(.bottom, 40)
                    .padding(.horizontal, 24)
                    .frame(maxWidth: Violet.column, alignment: .leading)
                    .frame(maxWidth: .infinity)
                }
                .id("\(section.rawValue)-\(stamp)")
                .scrollIndicators(.never)
            }
        }
        .background(Violet.ground)
        // asked for from outside (the sidebar's models item) while Settings is already open, or about to be
        .onChange(of: router.modelsAsked) { _, _ in section = .models; router.openModels = false }
        .onAppear { router.openModels = false }
    }

    private var cloudModels: some View {
        VStack(alignment: .leading, spacing: 8) {
            ModelsSectionHeading("ChatGPT account")
                .frame(minHeight: 22)
            ModelsAccountRow()
            ModelsSectionHeading("GitHub account")
                .frame(minHeight: 22)
                .padding(.top, 10)
            ModelsGitHubRow()
        }
    }

    private var localModels: some View {
        HostLocalModelsView(host: AppDelegate.shared, scrolls: false, heading: "On this Mac")
    }
}

/// A keyboard shortcut, shown quietly beside what it does.
struct Shortcut: View {
    let keys: String
    init(_ keys: String) { self.keys = keys }
    var body: some View {
        Text(keys).font(.system(size: 11.5)).foregroundStyle(Violet.inkFaint).monospacedDigit()
    }
}

/// Isolated `Emulator` observers for the Violet phone tab so `AgentShell` never re-evaluates on emulator state changes.
private struct PairedPhoneEmulatorScreen: View {
    @ObservedObject private var emulator = Emulator.shared
    var body: some View {
        EmulatorScreen(emulator: emulator, still: !emulator.on, accessibilityScope: "violet_tab.preview")
    }
}

private struct PairedPhoneEmulatorButton: View {
    @ObservedObject private var emulator = Emulator.shared
    var body: some View {
        HStack(spacing: 6) {
            if emulator.on {
                Button("Turn the emulator off") { emulator.stop() }.buttonStyle(Pill(height: 34))
                    .accessibilityIdentifier("violet_tab.emulator.toggle")
            } else {
                Button("Start the emulator") { emulator.start() }.buttonStyle(Pill(kind: .dark, height: 34))
                    .accessibilityIdentifier("violet_tab.emulator.toggle")
            }
        }
    }
}

private struct UnpairedEmulatorHintButton: View {
    @ObservedObject private var emulator = Emulator.shared
    let action: () -> Void
    var body: some View {
        if !emulator.on {
            Button("No phone? Start the emulator", action: action)
                .buttonStyle(.plain).font(Violet.text(12.5)).foregroundStyle(Violet.inkSoft)
        }
    }
}

/// At the top of the chat after setup: a Violet can be paired from the Violet page. Closed, it stays closed.
struct ConnectVioletBanner: View {
    let connect: () -> Void
    let close: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "iphone").font(.system(size: 16)).foregroundStyle(Violet.ink).frame(width: 22)
            Text("Have a Violet?").font(Violet.text(15).weight(.medium)).foregroundStyle(Violet.ink)
            Spacer(minLength: 8)
            Button("Connect it", action: connect).buttonStyle(Pill(kind: .dark))
                .accessibilityIdentifier("chat.connect_banner.connect")
            Button(action: close) {
                Image(systemName: "xmark").font(.system(size: 12, weight: .semibold)).foregroundStyle(Violet.inkSoft)
                    .frame(width: 28, height: 28).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Close")
            .accessibilityLabel("Close")
            .accessibilityIdentifier("chat.connect_banner.close")
        }
        .padding(.leading, 16).padding(.trailing, 10).padding(.vertical, 10)
        .background(Violet.raised, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(Violet.edge, lineWidth: 1))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("chat.connect_banner")
    }
}

// Size only this window and only on a layout change. Keep its right edge beside the coding app.
private struct PreviewWindowFit: NSViewRepresentable {
    let width: CGFloat?

    final class Anchor: NSView {
        var target: CGFloat? { didSet { if target != oldValue { schedule() } } }
        private var previousWidth: CGFloat?
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            schedule()
        }

        private func schedule() {
            DispatchQueue.main.async { [weak self] in self?.fit() }
        }

        private func fit() {
            guard let window, !window.styleMask.contains(.fullScreen), !window.inLiveResize,
                  let bounds = window.screen?.visibleFrame else { return }
            var frame = window.frame
            let width: CGFloat
            if let target {
                if previousWidth == nil { previousWidth = frame.width >= 760 ? frame.width : 980 }
                width = target
            } else if let previousWidth {
                width = min(previousWidth, bounds.width)
                self.previousWidth = nil
            } else { return }
            guard abs(frame.width - width) > 1 else { return }
            frame.origin.x = max(bounds.minX, min(frame.maxX - width, bounds.maxX - width))
            frame.size.width = width
            window.setFrame(frame, display: true)
        }
    }

    func makeNSView(context: Context) -> Anchor { Anchor() }
    func updateNSView(_ view: Anchor, context: Context) { view.target = width }
}
