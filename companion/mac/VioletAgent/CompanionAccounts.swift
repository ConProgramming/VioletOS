// Account controls live in the companion. Builders only receive deployment results.
import Foundation
import SwiftUI
import LocalAuthentication

struct CompanionAccountResult: Decodable {
    var state: String?
    var username: String?
    var message: String?
}

@MainActor
final class CompanionAccounts: ObservableObject {
    static let shared = CompanionAccounts()
    @Published var github = CompanionAccountResult()
    private nonisolated static func githubAccount() async -> CompanionAccountResult {
        guard let script = Bundle.main.url(forResource: "publishing_account", withExtension: "py") else {
            return CompanionAccountResult(state: "error", message: "The companion account helper is missing.")
        }
        let gh = AgentSetupTool.githubCLI
        return await Task.detached(priority: .utility) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            process.arguments = ["-E", "-s", "-B", script.path]
            var environment = ProcessInfo.processInfo.environment
            environment["VIOLET_GH_BIN"] = gh
            process.environment = environment
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            do {
                try process.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                guard process.terminationStatus == 0 else { throw CocoaError(.executableRuntimeMismatch) }
                return try JSONDecoder().decode(CompanionAccountResult.self, from: data)
            } catch {
                return CompanionAccountResult(state: "error", message: "Could not run the companion account helper.")
            }
        }.value
    }

    func refreshGitHub() async {
        github = await Self.githubAccount()
    }

}

struct CompanionSettingsView: View {
    @EnvironmentObject private var model: AgentModel
    @ObservedObject var accounts = CompanionAccounts.shared
    @State private var showLocalModels = false

    var body: some View {
        Form {
            Section("Local Models") {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.localModelsSummary.shortLabel)
                            .monospacedDigit()
                        if let names = model.localModelsSummary.runningNamesSummary {
                            Text(names)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    }
                    Spacer()
                    Button("Manage Local Models…") { showLocalModels = true }
                }
            }
            PublisherSettings()
            Section("GitHub") {
                GitHubSetupButton()
            }
            VoiceInstructionSection()
        }
        .formStyle(.grouped)
        .frame(minWidth: 520, minHeight: 520)
        .sheet(isPresented: $showLocalModels) {
            AgentModalPanel(title: "Local models", width: 560) {
                AgentModelDetailsView(model: model)
            }
        }
        .task {
            await accounts.refreshGitHub()
        }
    }
}

/// macOS Settings contains the shared inspection policy. Publishing and the
/// voice profile live in the selected phone's Settings tab.
struct HostPrivacySettings: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject private var onboarding = AppDelegate.shared.onboarding
    @AppStorage("authenticatePhoneInspection") private var authenticate = false
    @ObservedObject private var updater = AppUpdater.shared
    @State private var error: String?
    @State private var checking = false

    var body: some View {
        Form {
            Section("Updates") {
                Button("What’s new") {
                    AppDelegate.shared.whatsNew.reopen()
                    openWindow(id: "host")
                }
                .disabled(onboarding.needed)
                .accessibilityIdentifier("settings.updates.whatsnew")
                UpdateChannelPicker(updater: updater)
                Toggle("Check for updates automatically", isOn: updater.isConfigured ? $updater.automaticChecksEnabled : .constant(false))
                    .disabled(!updater.isConfigured)
                Text("Checks for signed Violet Agent updates at launch and periodically while open. You choose when to install.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Phone privacy") {
                Toggle("Require Touch ID or the Mac password to inspect discreet phones",
                       isOn: Binding(get: { authenticate }, set: update))
                    .disabled(checking)
                Text("Discreet phones lock when you switch profiles, leave Violet Agent or stop interacting for five minutes.")
                    .font(.callout).foregroundStyle(.secondary)
                if let error { Text(error).font(.callout).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
    }

    private func update(_ enabled: Bool) {
        checking = true
        error = nil
        Task { @MainActor in
            defer { checking = false }
            do {
                if try await LAContext().evaluatePolicy(.deviceOwnerAuthentication,
                    localizedReason: "Change phone inspection settings in Violet Agent.") {
                    authenticate = enabled
                }
            } catch { self.error = error.localizedDescription }
        }
    }
}
