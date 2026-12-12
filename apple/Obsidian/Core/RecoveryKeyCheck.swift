import Foundation

enum RecoveryKeyCheck {
    static func tail(_ typed: String, matches recoveryKey: String) -> Bool {
        let expected = recoveryKey.replacingOccurrences(of: "-", with: "").uppercased().suffix(4)
        guard expected.count == 4 else { return false }
        let entered = typed
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
            .replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "-", with: "")
        return entered == expected
    }
}
