// Pure-Foundation builder capability and OS-workspace detection policy for the unified chat.
// Shared between AgentModel (live Codex builder / voice tools) and host unit tests.
import Foundation

/// Resolved builder tool exposure, OS modification capability, and instructions for a build turn.
struct UnifiedBuilderConfiguration: Equatable, Sendable {
    let hasEmulator: Bool
    let canModifyOS: Bool
    let osWorkspacePath: String?
    let audience: CapabilityAudience
    let attachEmulatorTools: Bool
    let instructions: String
}

/// Centralized routing and tool-exposure policy so builders (from Mac, emulator, or paired
/// physical Violet) always prototype and visually verify in the bundled Preview emulator first.
enum UnifiedBuilderPolicy {
    /// Resolves the active writable VioletOS repository or `<support>/os-workspace` path.
    static func resolveOSWorkspacePath(
        effectiveLocalRepo: String?,
        osWorkspaceURL: String?
    ) -> String? {
        for raw in [effectiveLocalRepo, osWorkspaceURL] {
            guard let raw else { continue }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return nil
    }

    /// Computes builder audience, emulator tool availability, OS-edit availability, and routing
    /// instructions independent of whether the user spoke from the Mac, emulator, or physical Violet.
    static func configuration(
        hasEmulatorCapability: Bool,
        isEmulatorTarget: Bool,
        effectiveLocalRepo: String?,
        osWorkspaceURL: String?,
        hasPairedPhysicalPhone: Bool,
        baseInstructions: String
    ) -> UnifiedBuilderConfiguration {
        let resolvedOSPath = resolveOSWorkspacePath(
            effectiveLocalRepo: effectiveLocalRepo,
            osWorkspaceURL: osWorkspaceURL
        )
        let hasEmulator = hasEmulatorCapability || isEmulatorTarget
        let canModifyOS = hasEmulator && resolvedOSPath != nil
        let audience = CapabilityCatalog.builderAudience(canModifyOS: canModifyOS)
        let attachEmulatorTools = hasEmulator

        let instructions: String
        if hasEmulator && canModifyOS, let osPath = resolvedOSPath {
            let physicalSafety = hasPairedPhysicalPhone
                ? " Never push unverified OS edits directly to physical hardware: OS edits verified in Preview are staged automatically for explicit Send to Violet promotion, and only install user apps onto the physical phone via `install_app` after Preview verification when the user asks for the phone."
                : ""
            instructions = baseInstructions
                + " Prototype and visually verify ALL app and OS edits in the live bundled VioletOS Preview emulator first (regardless of whether the request came from a physical phone or the Mac). A writable VioletOS workspace is available at `\(osPath)`. You have unified user-app AND OS-edit capabilities: use `emulator_os_build_app` (emu-fast), `emulator_apps_hotswap`, `emulator_apps_rollback`, `emulator_os_reset` for built-in OS edits (e.g. `apps/open/home`, music, settings), `emulator_apps_build` and `emulator_apps_install` for workspace user apps, and `emulator_apps_launch`, `emulator_screenshot` (saves PNGs under screenshots/ inside this workspace), `emulator_ui_tree`, `emulator_ui_tap`, `emulator_ui_region_color`, `emulator_input_tap`, `emulator_input_swipe`, `emulator_input_home`, `emulator_logs`, `emulator_status`, and `emulator_apps_list` to verify visually. Publish stable semantic IDs for new app controls and verify state using the live tree before and after ID-based taps."
                + physicalSafety
        } else if hasEmulator {
            let physicalSafety = hasPairedPhysicalPhone
                ? " When a physical Violet is paired, prototype and verify in the live Preview emulator first, then install to the paired physical phone via `install_app` when requested."
                : ""
            instructions = baseInstructions
                + " Prototype and visually verify built apps in the live bundled VioletOS Preview emulator first using `emulator_apps_launch`, `emulator_screenshot` (saves PNGs under screenshots/ inside this workspace), `emulator_ui_tree`, `emulator_ui_tap`, `emulator_ui_region_color`, `emulator_input_tap`, `emulator_input_swipe`, `emulator_input_home`, `emulator_logs`, `emulator_status`, and `emulator_apps_list` after `install_app`. Publish stable semantic IDs for new app controls and verify state using the live tree before and after ID-based taps."
                + physicalSafety
        } else {
            instructions = baseInstructions
        }

        return UnifiedBuilderConfiguration(
            hasEmulator: hasEmulator,
            canModifyOS: canModifyOS,
            osWorkspacePath: resolvedOSPath,
            audience: audience,
            attachEmulatorTools: attachEmulatorTools,
            instructions: instructions
        )
    }

    /// True when the voice/conversation `emulator_capability` bridge tool may drive the Preview emulator.
    static func shouldAllowEmulatorCapabilityCall(
        hasEmulatorCapability: Bool,
        isEmulatorTarget: Bool,
        osWorkspaceAvailable: Bool
    ) -> Bool {
        hasEmulatorCapability || isEmulatorTarget || osWorkspaceAvailable
    }
}
