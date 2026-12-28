import ObsidianVault
import SwiftUI

enum VaultSidebarMode: Equatable {
    case expanded, rail, drawer

    static let expandedWidth: CGFloat = 1100
    static let collapsedKey = "vaultSidebarCollapsed"

    static func resolve(width: CGFloat, collapsed: Bool) -> Self {
        if width < 800 { return .drawer }
        return collapsed || width < expandedWidth ? .rail : .expanded
    }
}

struct VaultScope: Hashable {
    let id: String?
    let name: String

    static let all = VaultScope(id: nil, name: "All items")
}

extension AppModel {
    func scope(for id: String?) -> VaultScope {
        guard let id else { return .all }
        return VaultScope(id: id, name: vaults.first { $0.id == id }?.name ?? "Vault")
    }

    func glyph(for vaultId: String) -> IconGlyph {
        vaults.first { $0.id == vaultId }?.shownIcon.glyph ?? .vaultHome
    }
}

extension VaultView {
    var shownIcon: VaultIcon { icon ?? (personal ? .home : .vault) }
}

extension VaultIcon {
    static let choices: [VaultIcon] = [.home, .briefcase, .people, .server, .plane, .vault]

    var glyph: IconGlyph {
        switch self {
        case .home: return .vaultHome
        case .briefcase: return .vaultWork
        case .people: return .vaultFamily
        case .server: return .vaultServers
        case .plane: return .vaultTravel
        case .vault: return .navVault
        }
    }

    var name: String {
        switch self {
        case .home: return "Home"
        case .briefcase: return "Briefcase"
        case .people: return "People"
        case .server: return "Server"
        case .plane: return "Plane"
        case .vault: return "Vault"
        }
    }
}
