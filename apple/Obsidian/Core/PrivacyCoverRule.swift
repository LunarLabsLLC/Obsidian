import SwiftUI

enum PrivacyCoverRule {
    #if os(iOS)
    static func covers(phase: AppModel.Phase, scene: ScenePhase) -> Bool {
        switch scene {
        case .active: return false
        case .background: return phase != .welcome
        default: return showsVaultContents(phase)
        }
    }

    private static func showsVaultContents(_ phase: AppModel.Phase) -> Bool {
        switch phase {
        case .open, .recoveryKey: return true
        case .welcome, .creating, .locked: return false
        }
    }
    #else
    static func covers(phase _: AppModel.Phase, scene _: ScenePhase) -> Bool {
        false
    }
    #endif
}
