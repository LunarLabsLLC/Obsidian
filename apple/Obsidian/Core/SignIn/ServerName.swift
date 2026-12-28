import Foundation
import ObsidianVault

enum ServerName {
    static let moonstead = "Moonstead"

    static func host(of server: String) -> String {
        guard let url = URL(string: server), let name = url.host(), !name.isEmpty else { return server }
        return url.port.map { "\(name):\($0)" } ?? name
    }

    static func shown(_ server: String) -> String {
        server == builtInServerUrl() ? moonstead : host(of: server)
    }
}
