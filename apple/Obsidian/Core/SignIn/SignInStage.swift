#if DEBUG && os(iOS)
import Foundation
import ObsidianVault

enum SignInStage: String {
    case create
    case welcome
    case browser
    case browserFailed = "browser-failed"
    case openVault = "open-vault"
    case logIn = "log-in"
    case logInFailed = "log-in-failed"
    case instance
    case insecure
    case warning
    case unlockMoonstead = "unlock-moonstead"
    case unlockSelfHosted = "unlock-self-hosted"

    private static let example = CheckedServer(
        serverUrl: "https://vault.example.com", builtIn: false, signupMode: .open
    )

    static var requested: SignInStage? {
        let arguments = ProcessInfo.processInfo.arguments
        guard let flag = arguments.firstIndex(of: "-obsidian-stage"), arguments.indices.contains(flag + 1) else {
            return nil
        }
        return SignInStage(rawValue: arguments[flag + 1])
    }

    func link(_ directory: URL) {
        let server: String
        switch self {
        case .unlockMoonstead: server = builtInServerUrl()
        case .unlockSelfHosted: server = Self.example.serverUrl
        default: return
        }
        try? Data(server.utf8).write(to: directory.appendingPathComponent("server"))
    }

    @MainActor
    func show(in model: AppModel) {
        guard !model.session.exists else { return }
        switch self {
        case .create:
            model.phase = .creating
        case .welcome:
            model.instance = Self.example
        case .browser:
            model.phase = .browser
        case .browserFailed:
            model.phase = .browser
            model.browserFailed = true
        case .openVault:
            model.phase = .signIn
        case .logIn, .logInFailed:
            model.instance = Self.example
            model.phase = .signIn
            guard self == .logInFailed else { return }
            model.typed = SignInDraft(
                account: "a734029c81df4b029e51f6a06b7c1e32",
                secretKey: String(repeating: "x", count: 20),
                password: String(repeating: "x", count: 14)
            )
            model.signInFault = .server("vault.example.com did not answer. Check the address and your connection.")
        case .instance:
            model.address = Self.example.serverUrl
            model.phase = .instance
        case .insecure:
            model.address = "http://vault.example.com"
            model.fieldFailure = Messages.addressInsecure
            model.phase = .instance
        case .warning:
            model.candidate = Self.example
            model.phase = .instance
        case .unlockMoonstead, .unlockSelfHosted:
            break
        }
    }
}
#endif
