// Small, Violet-styled update controls: left-sidebar "Update available" item,
// compact download/install/relaunch sheet with progress and retryable error state,
// and Settings toggle for automatic checks.
import SwiftUI

/// Small item in the left sidebar shown only when a newer compatible update is available (or in progress).
struct SidebarUpdateItem: View {
    @ObservedObject var updater: AppUpdater

    var body: some View {
        if updater.shouldShowSidebarItem {
            Button {
                updater.beginInstallFromSidebar()
            } label: {
                HStack(spacing: 9) {
                    leadingGlyph
                    Text(title)
                        .font(Violet.text(13).weight(.medium))
                        .foregroundStyle(Violet.ink)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if let trailing {
                        Text(trailing)
                            .font(Violet.text(11.5).monospacedDigit())
                            .foregroundStyle(isFailed ? Violet.problemInk : Violet.inkSoft)
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .contentShape(Rectangle())
            }
            .buttonStyle(FilledRow())
            .padding(.bottom, 8)
            .help("Install the new version of Violet Agent")
            .transition(.opacity)
        }
    }

    private var isFailed: Bool {
        if case .failed = updater.phase { return true }
        return false
    }

    @ViewBuilder private var leadingGlyph: some View {
        switch updater.phase {
        case .checking, .downloading, .extracting, .installing:
            AgentRing(mode: .load).frame(width: 15, height: 15)
        case .failed:
            Image(systemName: "exclamationmark.circle.fill")
                .font(.system(size: 12.5))
                .foregroundStyle(Violet.problemInk)
                .frame(width: 15)
        case .idle, .readyToInstall, .upToDate:
            Circle()
                .fill(Violet.live)
                .frame(width: 7, height: 7)
                .frame(width: 15)
        }
    }

    private var title: String {
        switch updater.phase {
        case .checking: return "Checking update…"
        case .downloading: return "Downloading…"
        case .extracting: return "Verifying…"
        case .readyToInstall: return "Ready to install"
        case .installing: return "Installing…"
        case .failed: return "Update failed"
        case .idle, .upToDate: return "Update available"
        }
    }

    private var trailing: String? {
        switch updater.phase {
        case .downloading(let received, let expected):
            if let expected, expected > 0 {
                let pct = min(100, Int((Double(received) / Double(expected) * 100).rounded()))
                return "\(pct)%"
            }
            return nil
        case .failed:
            return "Retry"
        default:
            return updater.availableUpdate?.displayVersion
        }
    }
}

/// Compact download / verify / install & relaunch flow sheet matching Violet's modal sheets.
struct UpdateSheet: View {
    @ObservedObject var updater: AppUpdater

    private static let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .file
        f.allowedUnits = [.useMB, .useKB]
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(heading)
                .font(Violet.display(24))
                .foregroundStyle(Violet.ink)

            content

            HStack(spacing: 8) {
                Spacer()
                actions
            }
            .padding(.top, 4)
        }
        .padding(26)
        .frame(width: 400)
        .background(Violet.ground)
    }

    private var versionLabel: String {
        updater.availableUpdate?.displayVersion ?? "new version"
    }

    private var heading: String {
        switch updater.phase {
        case .checking: return "Checking for updates"
        case .downloading: return "Downloading update"
        case .extracting: return "Verifying update"
        case .readyToInstall: return "Ready to install"
        case .installing: return "Installing update"
        case .upToDate: return "Up to date"
        case .failed: return "Update failed"
        case .idle: return "Update available"
        }
    }

    @ViewBuilder private var content: some View {
        switch updater.phase {
        case .checking:
            HStack(spacing: 10) {
                AgentRing(mode: .load).frame(width: 18, height: 18)
                Text("Checking TellViolet for a signed build…")
                    .font(Violet.text(13.5))
                    .foregroundStyle(Violet.inkSoft)
            }

        case .downloading(let received, let expected):
            VStack(alignment: .leading, spacing: 10) {
                Text("Downloading Violet Agent \(versionLabel)…")
                    .font(Violet.text(13.5))
                    .foregroundStyle(Violet.inkSoft)
                UpdateProgressBar(fraction: progressFraction(received: received, expected: expected))
                Text(downloadDetail(received: received, expected: expected))
                    .font(Violet.text(12).monospacedDigit())
                    .foregroundStyle(Violet.inkFaint)
            }

        case .extracting(let progress):
            VStack(alignment: .leading, spacing: 10) {
                Text(progress > 0 ? "Signature verified. Preparing Violet Agent \(versionLabel)…" : "Verifying signature and preparing Violet Agent \(versionLabel)…")
                    .font(Violet.text(13.5))
                    .foregroundStyle(Violet.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
                UpdateProgressBar(fraction: progress > 0 ? progress : nil)
            }

        case .readyToInstall(let version):
            VStack(alignment: .leading, spacing: 8) {
                Text("Violet Agent \(version) has been downloaded and verified.")
                    .font(Violet.text(13.5))
                    .foregroundStyle(Violet.ink)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Violet Agent will close and reopen with the new version. Your chats and settings stay intact.")
                    .font(Violet.text(12.5))
                    .foregroundStyle(Violet.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
            }

        case .installing:
            HStack(spacing: 10) {
                AgentRing(mode: .load).frame(width: 18, height: 18)
                Text("Installing Violet Agent \(versionLabel) and relaunching…")
                    .font(Violet.text(13.5))
                    .foregroundStyle(Violet.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
            }

        case .upToDate:
            Text("Violet Agent \(updater.currentVersion) (build \(updater.currentBuild)) is the latest compatible version.")
                .font(Violet.text(13.5))
                .foregroundStyle(Violet.inkSoft)
                .fixedSize(horizontal: false, vertical: true)

        case .failed(let message):
            VStack(alignment: .leading, spacing: 6) {
                Text("Could not complete update")
                    .font(Violet.text(12.5).weight(.medium))
                    .foregroundStyle(Violet.problemInk)
                Text(message)
                    .font(Violet.text(13))
                    .foregroundStyle(Violet.ink)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(RoundedRectangle(cornerRadius: Violet.tile, style: .continuous).fill(Violet.problemTile))

        case .idle:
            Text("Violet Agent \(versionLabel) is available (you have \(updater.currentVersion)).")
                .font(Violet.text(13.5))
                .foregroundStyle(Violet.inkSoft)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder private var actions: some View {
        switch updater.phase {
        case .checking, .downloading:
            Button("Cancel") { updater.cancelActiveFlow() }
                .buttonStyle(Pill())
                .keyboardShortcut(.cancelAction)
            Button("Hide") { updater.closeSheet() }
                .buttonStyle(Pill())

        case .extracting:
            Button("Hide") { updater.closeSheet() }
                .buttonStyle(Pill())

        case .readyToInstall:
            Button("Later") { updater.deferInstall() }
                .buttonStyle(Pill())
                .keyboardShortcut(.cancelAction)
            Button("Install and relaunch") { updater.confirmInstallAndRelaunch() }
                .buttonStyle(Pill(kind: .dark))
                .keyboardShortcut(.defaultAction)

        case .installing:
            EmptyView()

        case .failed:
            Button("Close") { updater.closeSheet() }
                .buttonStyle(Pill())
                .keyboardShortcut(.cancelAction)
            Button("Try again") { updater.retryInstall() }
                .buttonStyle(Pill(kind: .dark))
                .keyboardShortcut(.defaultAction)

        case .upToDate:
            Button("Done") { updater.closeSheet() }
                .buttonStyle(Pill(kind: .dark))
                .keyboardShortcut(.defaultAction)

        case .idle:
            Button("Later") { updater.closeSheet() }
                .buttonStyle(Pill())
                .keyboardShortcut(.cancelAction)
            Button("Download and install") { updater.beginInstallFromSidebar() }
                .buttonStyle(Pill(kind: .dark))
                .keyboardShortcut(.defaultAction)
        }
    }

    private func progressFraction(received: UInt64, expected: UInt64?) -> Double? {
        guard let expected, expected > 0 else { return nil }
        return min(max(Double(received) / Double(expected), 0), 1)
    }

    private func downloadDetail(received: UInt64, expected: UInt64?) -> String {
        let got = Self.byteFormatter.string(fromByteCount: Int64(min(received, UInt64(Int64.max))))
        if let expected, expected > 0 {
            let total = Self.byteFormatter.string(fromByteCount: Int64(min(expected, UInt64(Int64.max))))
            let pct = min(100, Int((Double(received) / Double(expected) * 100).rounded()))
            return "\(got) of \(total) · \(pct)%"
        }
        return "\(got) downloaded"
    }
}

private struct UpdateProgressBar: View {
    let fraction: Double?

    var body: some View {
        if let fraction {
            GeometryReader { g in
                Capsule().fill(Violet.fill).overlay(alignment: .leading) {
                    Capsule()
                        .fill(Violet.live)
                        .frame(width: max(6, g.size.width * min(max(fraction, 0), 1)))
                }
            }
            .frame(height: 4)
            .animation(.easeOut(duration: 0.16), value: fraction)
        } else {
            ProgressView()
                .progressViewStyle(.linear)
                .tint(Violet.live)
                .controlSize(.small)
        }
    }
}

struct UpdateChannelPicker: View {
    @ObservedObject var updater: AppUpdater

    var body: some View {
        Picker("Release channel", selection: $updater.channel) {
            Text("Stable").tag(UpdateChannel.stable)
            Text("Beta").tag(UpdateChannel.beta)
        }
        .pickerStyle(.menu)
        .fixedSize()
        .disabled(!updater.canChangeChannel)
        .accessibilityIdentifier("settings.updates.channel")
        Text("Beta includes early builds that may have bugs. Switching back to Stable waits for a newer stable build.")
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Update controls and status on the Settings page.
struct UpdateSettingsSection: View {
    @ObservedObject var updater: AppUpdater
    let onOpenUpdate: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            UpdateChannelPicker(updater: updater)
            Toggle("Check for updates automatically", isOn: updater.isConfigured ? $updater.automaticChecksEnabled : .constant(false))
                .toggleStyle(.switch)
                .disabled(!updater.isConfigured || Store.profile == "Dev")
                .font(Violet.text(13))
                .foregroundStyle(Violet.ink)
            HStack(alignment: .center, spacing: 12) {
                Text(detailLine)
                    .font(Violet.text(12))
                    .foregroundStyle(Violet.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if updater.availableUpdate != nil {
                    Button("Update available…", action: onOpenUpdate)
                        .buttonStyle(Pill(kind: .dark, height: 26))
                } else if updater.isConfigured {
                    Button("Check now") { updater.checkNowFromSettings() }
                        .buttonStyle(Pill(height: 26))
                }
            }
            Button("What’s new") { AppDelegate.shared.whatsNew.reopen() }
                .buttonStyle(Pill(height: 26))
                .accessibilityIdentifier("settings.updates.whatsnew")
        }
    }

    private var detailLine: String {
        let base = "Version \(updater.currentVersion) (\(updater.currentBuild))"
        if !updater.isConfigured {
            return "\(base) · Automatic updates are off in this local build."
        }
        if let update = updater.availableUpdate {
            return "\(base) · Version \(update.displayVersion) is ready."
        }
        if let note = updater.statusNote, !note.isEmpty {
            return "\(base) · \(note)"
        }
        return "\(base) · Checks at launch and when you return to Violet."
    }
}
