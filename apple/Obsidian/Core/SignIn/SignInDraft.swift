import Foundation

struct SignInDraft: Equatable {
    var account = ""
    var secretKey = ""
    var password = ""

    var accountId: String? {
        let symbols = account.lowercased().filter { !$0.isWhitespace && $0 != "-" }
        guard symbols.count == 32, symbols.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return symbols
    }

    func filled(withAccount: Bool) -> Bool {
        !password.isEmpty && !blank(secretKey) && (!withAccount || !blank(account))
    }

    private func blank(_ text: String) -> Bool {
        text.allSatisfy(\.isWhitespace)
    }
}

struct AccountKit: Equatable {
    let accountId: String
    let secretKey: String
}

enum SignInFault: Equatable {
    case account(String)
    case secretKey(String)
    case password(String)
    case kit(String)
    case server(String)

    var notice: String? {
        switch self {
        case .kit(let text), .server(let text): return text
        default: return nil
        }
    }

    var retries: Bool {
        if case .server = self { return true }
        return false
    }
}

enum BrowserErrand {
    case enter
    case openVault
    case finishSignUp
}
