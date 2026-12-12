import SwiftUI

enum PrivacyCoverRule {
    #if os(iOS)
    static func covers(phase: AppModel.Phase, enteringKey: Bool = false, scene: ScenePhase) -> Bool {
        switch scene {
        case .active: return false
        case .background: return phase != .welcome
        default: return enteringKey || showsVaultContents(phase)
        }
    }

    private static func showsVaultContents(_ phase: AppModel.Phase) -> Bool {
        switch phase {
        case .open, .recoveryKey: return true
        case .welcome, .creating, .locked, .newPassword: return false
        }
    }
    #else
    static func covers(phase _: AppModel.Phase, enteringKey _: Bool = false, scene _: ScenePhase) -> Bool {
        false
    }
    #endif
}
