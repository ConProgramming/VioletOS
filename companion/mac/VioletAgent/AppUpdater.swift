// In-app updater powered by Sparkle 2 (pinned Sparkle.framework) with a custom SPUUserDriver.
// Silent launch + periodic checks update the left sidebar without startup pop-ups; the user clicks
// "Update available" to download/verify and explicitly initiates "Install and relaunch".
import AppKit
import Foundation
import Sparkle

@MainActor
final class AppUpdater: NSObject, ObservableObject {
    static let shared = AppUpdater()

    @Published var channel: UpdateChannel {
        didSet {
            guard channel != oldValue else { return }
            defaults.set(channel.rawValue, forKey: UpdateChannel.defaultsKey)
            availableUpdate = nil
            statusNote = nil
            lastCheckedAt = nil
            phase = .idle
            if automaticChecksEnabled { checkForUpdatesSilently() }
        }
    }
    @Published private(set) var probing = false
    var canChangeChannel: Bool { isConfigured && !probing && !phase.isActiveFlow && !showUpdateSheet }

    @Published var automaticChecksEnabled: Bool {
        didSet {
            guard automaticChecksEnabled != oldValue else { return }
            defaults.set(automaticChecksEnabled, forKey: UpdaterPolicy.automaticChecksDefaultsKey)
            recordStagingEvent("automatic_checks_toggled", details: ["enabled": automaticChecksEnabled])
            if automaticChecksEnabled {
                schedulePeriodicChecks()
                observeAppActivation()
                if isConfigured, !phase.isActiveFlow {
                    checkForUpdatesSilently()
                }
            } else {
                cancelPeriodicChecks()
                stopObservingAppActivation()
            }
        }
    }

    @Published private(set) var isConfigured = false
    @Published private(set) var configurationProblem: String?
    @Published private(set) var availableUpdate: UpdateCandidate?
    @Published private(set) var phase: UpdaterPhase = .idle
    @Published var showUpdateSheet = false
    @Published private(set) var lastCheckedAt: Date?
    @Published private(set) var statusNote: String?

    var currentVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "1.1"
    }

    var currentBuild: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "2"
    }

    var shouldShowSidebarItem: Bool {
        availableUpdate != nil || phase.isActiveFlow
    }

    private let defaults: UserDefaults
    private var config: ValidatedUpdaterConfig?
    private var updater: SPUUpdater?
    private var periodicTimer: Timer?
    private var activationObserver: NSObjectProtocol?
    private var lastCheckAttemptAt: Date?
    private var started = false
    private var activeUserInitiatedFlow = false
    private var pendingInstallStart = false
    private var manualSettingsProbe = false
    private var cancelBlock: (() -> Void)?
    private var installReply: ((SPUUserUpdateChoice) -> Void)?
    private var downloadedBytes: UInt64 = 0
    private var expectedBytes: UInt64?

    init(defaults: UserDefaults = AgentIsolation.defaults) {
        self.defaults = defaults
        self.channel = UpdateChannel.saved(in: defaults)
        self.automaticChecksEnabled = Store.profile != "Dev" && UpdaterPolicy.automaticChecksDefault(in: defaults)
        super.init()
    }

    func start() {
        guard !started else { return }
        started = true
        if Store.profile == "Dev" {
            configurationProblem = "Updates are disabled in Violet Agent Dev."
            return
        }

        let info = Bundle.main.infoDictionary ?? [:]
        switch UpdaterPolicy.validateConfiguration(info: info, bundleURL: Bundle.main.bundleURL) {
        case .failure(let error):
            isConfigured = false
            configurationProblem = error.description
            recordStagingEvent("configuration_invalid", details: ["error": error.description])
            return
        case .success(let validated):
            config = validated
            isConfigured = true
            configurationProblem = nil
            recordStagingEvent("launched", details: [
                "version": validated.shortVersion,
                "build": validated.bundleVersion,
                "automaticChecksEnabled": automaticChecksEnabled,
            ])
        }

        let spu = SPUUpdater(
            hostBundle: Bundle.main,
            applicationBundle: Bundle.main,
            userDriver: self,
            delegate: self
        )
        spu.clearFeedURLFromUserDefaults()
        // AppUpdater owns the silent check schedule so Sparkle never displays startup or permission prompts.
        spu.automaticallyChecksForUpdates = false
        spu.automaticallyDownloadsUpdates = false
        spu.sendsSystemProfile = false

        do {
            try spu.start()
            updater = spu
        } catch {
            isConfigured = false
            configurationProblem = "Could not start the updater (\(error.localizedDescription))."
            recordStagingEvent("start_failed", details: ["error": error.localizedDescription])
            return
        }

        if automaticChecksEnabled {
            checkForUpdatesSilently()
            schedulePeriodicChecks()
            observeAppActivation()
        } else {
            recordStagingEvent("automatic_checks_disabled")
        }
    }

    func stop() {
        cancelPeriodicChecks()
        stopObservingAppActivation()
    }

    func checkForUpdatesSilently() {
        guard isConfigured, let updater, !updater.sessionInProgress, !phase.isActiveFlow else { return }
        activeUserInitiatedFlow = false
        lastCheckAttemptAt = Date()
        recordStagingEvent("silent_check_started")
        probing = true
        updater.checkForUpdateInformation()
    }

    func checkNowFromSettings() {
        guard isConfigured, let updater else { return }
        if availableUpdate != nil {
            beginInstallFromSidebar()
            return
        }
        guard !updater.sessionInProgress else { return }
        manualSettingsProbe = true
        activeUserInitiatedFlow = false
        lastCheckAttemptAt = Date()
        statusNote = "Checking for updates…"
        recordStagingEvent("manual_probe_started")
        probing = true
        updater.checkForUpdateInformation()
    }

    /// Called when the user clicks "Update available" in the left sidebar (or retries after an error).
    func beginInstallFromSidebar() {
        guard isConfigured, let updater else { return }
        showUpdateSheet = true
        switch phase {
        case .checking, .downloading, .extracting, .readyToInstall, .installing:
            return
        case .idle, .upToDate, .failed:
            break
        }
        if updater.sessionInProgress {
            pendingInstallStart = true
            phase = .checking
            return
        }
        startUserInitiatedCheckNow()
    }

    private func startUserInitiatedCheckNow() {
        guard isConfigured, let updater else { return }
        pendingInstallStart = false
        activeUserInitiatedFlow = true
        manualSettingsProbe = false
        lastCheckAttemptAt = Date()
        downloadedBytes = 0
        expectedBytes = nil
        phase = .checking
        recordStagingEvent("user_install_flow_started")
        updater.checkForUpdates()
    }

    func retryInstall() {
        phase = .idle
        beginInstallFromSidebar()
    }

    func cancelActiveFlow() {
        if let cancel = cancelBlock {
            cancelBlock = nil
            cancel()
        }
        if let reply = installReply {
            installReply = nil
            // .skip on showReadyToInstallAndRelaunch cancels the pending install without skipping future reminders.
            reply(.skip)
        }
        activeUserInitiatedFlow = false
        phase = .idle
        showUpdateSheet = false
        recordStagingEvent("user_canceled")
    }

    func confirmInstallAndRelaunch() {
        guard let reply = installReply else { return }
        installReply = nil
        phase = .installing
        // AppKit blocks Quit AppleEvents while a modal sheet is attached to a window.
        // Dismiss the SwiftUI sheet (and any attached NSWindow sheets) before telling Sparkle to quit and relaunch.
        showUpdateSheet = false
        for window in NSApp.windows {
            for sheet in window.sheets {
                window.endSheet(sheet)
            }
        }
        recordStagingEvent("user_confirmed_install_and_relaunch")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            reply(.install)
        }
    }

    func closeSheet() {
        switch phase {
        case .readyToInstall:
            deferInstall()
        case .failed, .upToDate, .idle:
            phase = .idle
            showUpdateSheet = false
        case .checking, .downloading, .extracting, .installing:
            // Keep running in the background while sheet is dismissed; sidebar row shows live status.
            showUpdateSheet = false
        }
    }

    func deferInstall() {
        if let reply = installReply {
            installReply = nil
            reply(.skip)
        }
        activeUserInitiatedFlow = false
        phase = .idle
        showUpdateSheet = false
        recordStagingEvent("user_deferred_install")
    }

    private func schedulePeriodicChecks() {
        cancelPeriodicChecks()
        guard isConfigured, automaticChecksEnabled else { return }
        let interval = effectivePeriodicInterval()
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.automaticChecksEnabled else { return }
                self.checkForUpdatesSilently()
            }
        }
        timer.tolerance = min(interval * 0.1, 1800)
        RunLoop.main.add(timer, forMode: .common)
        periodicTimer = timer
    }

    private func cancelPeriodicChecks() {
        periodicTimer?.invalidate()
        periodicTimer = nil
    }

    private func observeAppActivation() {
        guard isConfigured, automaticChecksEnabled, activationObserver == nil else { return }
        activationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleAppDidBecomeActive()
            }
        }
    }

    private func stopObservingAppActivation() {
        if let observer = activationObserver {
            NotificationCenter.default.removeObserver(observer)
            activationObserver = nil
        }
    }

    private func handleAppDidBecomeActive() {
        let mostRecentCheck: Date?
        switch (lastCheckAttemptAt, lastCheckedAt) {
        case let (a?, b?): mostRecentCheck = max(a, b)
        case let (a?, nil): mostRecentCheck = a
        case let (nil, b?): mostRecentCheck = b
        case (nil, nil): mostRecentCheck = nil
        }
        guard UpdaterPolicy.shouldCheckOnActivation(
            automaticChecksEnabled: automaticChecksEnabled,
            lastCheckedAt: mostRecentCheck
        ) else {
            return
        }
        checkForUpdatesSilently()
    }

    private func effectivePeriodicInterval() -> TimeInterval {
        if config?.allowStaging == true,
           let raw = ProcessInfo.processInfo.environment["VIOLET_UPDATE_CHECK_INTERVAL_SECONDS"],
           let secs = Double(raw),
           secs >= 0.5 {
            return secs
        }
        return UpdaterPolicy.defaultPeriodicInterval
    }

    // MARK: - Staging test observability (strictly inactive unless signed Info.plist sets VioletAllowStagingFeed)

    private func recordStagingEvent(_ event: String, details: [String: Any] = [:]) {
        guard config?.allowStaging == true,
              let path = ProcessInfo.processInfo.environment["VIOLET_UPDATER_EVENT_LOG"],
              !path.isEmpty else {
            return
        }
        var payload = details
        payload["event"] = event
        payload["ts"] = ISO8601DateFormatter().string(from: Date())
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              var line = String(data: data, encoding: .utf8) else {
            return
        }
        line.append("\n")
        let url = URL(fileURLWithPath: path)
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        if let handle = try? FileHandle(forWritingTo: url) {
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: Data(line.utf8))
            try? handle.close()
        }
    }

    private func handleStagingAutoDriver(for event: String) {
        guard config?.allowStaging == true,
              let mode = ProcessInfo.processInfo.environment["VIOLET_UPDATER_AUTO_DRIVER"],
              !mode.isEmpty else {
            return
        }
        switch (mode, event) {
        case ("click-sidebar-and-install", "update_found"):
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.beginInstallFromSidebar()
            }
        case ("click-sidebar-and-install", "ready_to_install"):
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.confirmInstallAndRelaunch()
            }
        case ("click-sidebar-expect-error", "update_found"):
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.beginInstallFromSidebar()
            }
        default:
            break
        }
    }
}

// MARK: - SPUUpdaterDelegate

extension AppUpdater: SPUUpdaterDelegate {
    nonisolated func allowedChannels(for updater: SPUUpdater) -> Set<String> {
        MainActor.assumeIsolated { channel.allowedChannels }
    }

    nonisolated func feedURLString(for updater: SPUUpdater) -> String? {
        MainActor.assumeIsolated {
            config?.feedURL.absoluteString
        }
    }

    nonisolated func feedParameters(for updater: SPUUpdater, sendingSystemProfile sendingProfile: Bool) -> [[String: String]] {
        []
    }

    nonisolated func updaterShouldPromptForPermissionToCheck(forUpdates updater: SPUUpdater) -> Bool {
        false
    }

    nonisolated func updater(_ updater: SPUUpdater, shouldDownloadReleaseNotesForUpdate item: SUAppcastItem) -> Bool {
        false
    }

    nonisolated func updater(_ updater: SPUUpdater, mayPerform updateCheck: SPUUpdateCheck) throws {
        try MainActor.assumeIsolated {
            guard isConfigured else {
                throw NSError(
                    domain: "com.immortal.violet.updater",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: configurationProblem ?? "Updater is not configured."]
                )
            }
            if updateCheck == .updatesInBackground {
                throw NSError(
                    domain: "com.immortal.violet.updater",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Background pop-up checks are disabled."]
                )
            }
        }
    }

    nonisolated func updater(_ updater: SPUUpdater, shouldProceedWithUpdate item: SUAppcastItem, updateCheck: SPUUpdateCheck) throws {
        try MainActor.assumeIsolated {
            guard let config else {
                throw NSError(
                    domain: "com.immortal.violet.updater",
                    code: 3,
                    userInfo: [NSLocalizedDescriptionKey: "Updater configuration is missing."]
                )
            }
            let allowed = channel.accepts(item.channel) && UpdaterPolicy.itemAllowed(
                installationType: item.installationType,
                isInformationOnly: item.isInformationOnlyUpdate,
                fileURL: item.fileURL,
                feedURL: config.feedURL,
                allowStaging: config.allowStaging
            )
            guard allowed else {
                recordStagingEvent("item_rejected", details: [
                    "url": item.fileURL?.absoluteString ?? "",
                    "installationType": item.installationType,
                    "informationOnly": item.isInformationOnlyUpdate,
                ])
                throw NSError(
                    domain: "com.immortal.violet.updater",
                    code: 4,
                    userInfo: [NSLocalizedDescriptionKey: "This update is not a signed Violet Agent app from TellViolet."]
                )
            }
        }
    }

    nonisolated func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
        MainActor.assumeIsolated {
            guard channel.accepts(item.channel) else { return }
            let candidate = UpdateCandidate(
                version: item.displayVersionString,
                build: item.versionString,
                minimumSystemVersion: item.minimumSystemVersion,
                fileURL: item.fileURL, channel: item.channel
            )
            let wasAlreadyKnown = availableUpdate == candidate
            availableUpdate = candidate
            lastCheckedAt = Date()
            if manualSettingsProbe {
                statusNote = "Version \(candidate.displayVersion) is available"
                manualSettingsProbe = false
            } else {
                statusNote = nil
            }
            recordStagingEvent("update_found", details: [
                "version": candidate.version,
                "build": candidate.build,
                "userInitiated": activeUserInitiatedFlow,
            ])
            if !wasAlreadyKnown && !activeUserInitiatedFlow {
                handleStagingAutoDriver(for: "update_found")
            }
        }
    }

    nonisolated func updaterDidNotFindUpdate(_ updater: SPUUpdater, error: any Error) {
        MainActor.assumeIsolated {
            lastCheckedAt = Date()
            if !activeUserInitiatedFlow {
                availableUpdate = nil
            }
            if manualSettingsProbe {
                statusNote = "Up to date"
                manualSettingsProbe = false
            }
            recordStagingEvent("up_to_date", details: [
                "description": error.localizedDescription,
            ])
        }
    }

    nonisolated func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor updateCheck: SPUUpdateCheck, error: (any Error)?) {
        MainActor.assumeIsolated {
            probing = false
            if let error {
                let ns = error as NSError
                let isNoUpdate = ns.domain == SUSparkleErrorDomain && ns.code == Int(SUError.noUpdateError.rawValue)
                if !isNoUpdate {
                    let message = UpdaterPolicy.friendlyErrorMessage(for: ns)
                    if manualSettingsProbe {
                        statusNote = message
                        manualSettingsProbe = false
                    }
                    recordStagingEvent("cycle_error", details: [
                        "check": updateCheck.rawValue,
                        "domain": ns.domain,
                        "code": ns.code,
                        "message": message,
                        "debug": ns.description,
                    ])
                }
            }
            if updateCheck == .updates {
                activeUserInitiatedFlow = false
            }
            if pendingInstallStart && !updater.sessionInProgress {
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.pendingInstallStart else { return }
                    self.startUserInitiatedCheckNow()
                }
            }
        }
    }
}

// MARK: - SPUUserDriver

extension AppUpdater: SPUUserDriver {
    nonisolated func show(_ request: SPUUpdatePermissionRequest, reply: @escaping (SUUpdatePermissionResponse) -> Void) {
        MainActor.assumeIsolated {
            reply(SUUpdatePermissionResponse(automaticUpdateChecks: false, sendSystemProfile: false))
        }
    }

    nonisolated func showUserInitiatedUpdateCheck(cancellation: @escaping () -> Void) {
        MainActor.assumeIsolated {
            cancelBlock = cancellation
            phase = .checking
            showUpdateSheet = true
        }
    }

    nonisolated func showUpdateFound(with appcastItem: SUAppcastItem, state: SPUUserUpdateState, reply: @escaping (SPUUserUpdateChoice) -> Void) {
        MainActor.assumeIsolated {
            let candidate = UpdateCandidate(
                version: appcastItem.displayVersionString,
                build: appcastItem.versionString,
                minimumSystemVersion: appcastItem.minimumSystemVersion,
                fileURL: appcastItem.fileURL, channel: appcastItem.channel
            )
            availableUpdate = candidate
            cancelBlock = nil

            guard activeUserInitiatedFlow else {
                // Never pop up UI for non-user-initiated checks.
                reply(.dismiss)
                return
            }

            if state.stage == .installing {
                installReply = reply
                recordStagingEvent("ready_to_install", details: ["version": candidate.displayVersion])
                confirmInstallAndRelaunch()
            } else {
                // User clicked "Update available": proceed directly to download, signature verification,
                // and automatic install & relaunch once ready.
                downloadedBytes = 0
                expectedBytes = nil
                phase = .downloading(received: 0, expected: nil)
                reply(.install)
            }
        }
    }

    nonisolated func showUpdateReleaseNotes(with downloadData: SPUDownloadData) {}

    nonisolated func showUpdateReleaseNotesFailedToDownloadWithError(_ error: any Error) {}

    nonisolated func showUpdateNotFoundWithError(_ error: any Error, acknowledgement: @escaping () -> Void) {
        MainActor.assumeIsolated {
            cancelBlock = nil
            installReply = nil
            availableUpdate = nil
            activeUserInitiatedFlow = false
            statusNote = "Up to date"
            phase = .upToDate
            acknowledgement()
        }
    }

    nonisolated func showUpdaterError(_ error: any Error, acknowledgement: @escaping () -> Void) {
        MainActor.assumeIsolated {
            cancelBlock = nil
            installReply = nil
            activeUserInitiatedFlow = false
            let ns = error as NSError
            let message = UpdaterPolicy.friendlyErrorMessage(for: ns)
            phase = .failed(message: message)
            showUpdateSheet = true
            recordStagingEvent("updater_error", details: [
                "domain": ns.domain,
                "code": ns.code,
                "message": message,
                "debug": ns.description,
            ])
            acknowledgement()
        }
    }

    nonisolated func showDownloadInitiated(cancellation: @escaping () -> Void) {
        MainActor.assumeIsolated {
            cancelBlock = cancellation
            downloadedBytes = 0
            expectedBytes = nil
            phase = .downloading(received: 0, expected: nil)
            recordStagingEvent("download_started")
        }
    }

    nonisolated func showDownloadDidReceiveExpectedContentLength(_ expectedContentLength: UInt64) {
        MainActor.assumeIsolated {
            expectedBytes = expectedContentLength > 0 ? expectedContentLength : nil
            phase = .downloading(received: downloadedBytes, expected: expectedBytes)
        }
    }

    nonisolated func showDownloadDidReceiveData(ofLength length: UInt64) {
        MainActor.assumeIsolated {
            downloadedBytes += length
            phase = .downloading(received: downloadedBytes, expected: expectedBytes)
        }
    }

    nonisolated func showDownloadDidStartExtractingUpdate() {
        MainActor.assumeIsolated {
            cancelBlock = nil
            phase = .extracting(progress: 0)
            recordStagingEvent("verifying_and_extracting")
        }
    }

    nonisolated func showExtractionReceivedProgress(_ progress: Double) {
        MainActor.assumeIsolated {
            let clamped = min(max(progress, 0), 1)
            if case .extracting(let prev) = phase, prev == 0, clamped > 0 {
                recordStagingEvent("extraction_started", details: ["progress": clamped])
            }
            phase = .extracting(progress: clamped)
        }
    }

    nonisolated func showReady(toInstallAndRelaunch reply: @escaping (SPUUserUpdateChoice) -> Void) {
        MainActor.assumeIsolated {
            guard activeUserInitiatedFlow else {
                reply(.dismiss)
                return
            }
            let version = availableUpdate?.displayVersion ?? ""
            installReply = reply
            recordStagingEvent("ready_to_install", details: ["version": version])
            confirmInstallAndRelaunch()
        }
    }

    nonisolated func showInstallingUpdate(withApplicationTerminated applicationTerminated: Bool, retryTerminatingApplication: @escaping () -> Void) {
        MainActor.assumeIsolated {
            cancelBlock = nil
            installReply = nil
            phase = .installing
            showUpdateSheet = false
            for window in NSApp.windows {
                for sheet in window.sheets {
                    window.endSheet(sheet)
                }
            }
            recordStagingEvent("installing", details: ["terminated": applicationTerminated])
            if !applicationTerminated {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    retryTerminatingApplication()
                }
            }
        }
    }

    nonisolated func showUpdateInstalledAndRelaunched(_ relaunched: Bool, acknowledgement: @escaping () -> Void) {
        MainActor.assumeIsolated {
            recordStagingEvent("installed_and_relaunched", details: ["relaunched": relaunched])
            acknowledgement()
        }
    }

    nonisolated func dismissUpdateInstallation() {
        MainActor.assumeIsolated {
            cancelBlock = nil
            installReply = nil
            activeUserInitiatedFlow = false
            switch phase {
            case .failed, .upToDate:
                break
            default:
                phase = .idle
            }
        }
    }

    nonisolated func showUpdateInFocus() {
        MainActor.assumeIsolated {
            showUpdateSheet = true
        }
    }
}
