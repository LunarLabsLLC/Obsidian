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
        case .welcome, .browser, .signIn, .instance, .creating, .locked, .newPassword: return false
        }
    }
    #else
    static func covers(phase _: AppModel.Phase, enteringKey _: Bool = false, scene _: ScenePhase) -> Bool {
        false
    }
    #endif
}

enum PrivacyCoverEffect: Equatable {
    case stay
    case lock
    case offerBiometrics
}

struct PrivacyCoverState {
    #if os(iOS)
    private var leftForeground = false
    #endif

    func covers(phase: AppModel.Phase, enteringKey: Bool = false, scene: ScenePhase) -> Bool {
        PrivacyCoverRule.covers(phase: phase, enteringKey: enteringKey, scene: scene)
    }

    @MainActor
    mutating func apply(_ scene: ScenePhase, to model: AppModel) -> PrivacyCoverEffect {
        #if os(iOS)
        if scene == .background {
            leftForeground = true
            model.sceneLeftForeground()
            return .lock
        }
        if scene == .active, leftForeground {
            leftForeground = false
            return .offerBiometrics
        }
        #endif
        return .stay
    }
}
