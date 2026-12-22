import ObsidianVault
import SwiftUI

enum VaultSidebarMode: Equatable {
    case hidden, expanded, rail, drawer

    static let expandedWidth: CGFloat = 1100

    static func resolve(
        size: CGSize, tablet: Bool, compact: Bool, collapsed: Bool, vaultCount: Int
    ) -> Self {
        guard vaultCount > 1 else { return .hidden }
        if compact || size.width < 800 { return .drawer }
        if tablet && (size.width < expandedWidth || size.height > size.width) { return .drawer }
        return collapsed || size.width < expandedWidth ? .rail : .expanded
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
}
