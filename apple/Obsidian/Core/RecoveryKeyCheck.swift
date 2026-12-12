import Foundation

enum RecoveryKeyCheck {
    static func tail(_ typed: String, matches recoveryKey: String) -> Bool {
        let expected = RecoveryKeyText.symbols(recoveryKey).suffix(4)
        return expected.count == 4 && RecoveryKeyText.symbols(typed) == expected
    }
}
