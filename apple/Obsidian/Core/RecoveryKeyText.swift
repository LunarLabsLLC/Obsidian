import Foundation

enum RecoveryKeyText {
    static let length = 56
    private static let group = 4
    private static let separator = "-\u{200B}"
    private static let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func symbols(_ text: some StringProtocol) -> String {
        String(
            text.uppercased()
                .replacingOccurrences(of: "O", with: "0")
                .replacingOccurrences(of: "I", with: "1")
                .replacingOccurrences(of: "L", with: "1")
                .filter(alphabet.contains)
        )
    }

    static func grouped(_ text: String) -> String {
        let symbols = Array(symbols(text).prefix(length))
        return stride(from: 0, to: symbols.count, by: group)
            .map { String(symbols[$0..<min($0 + group, symbols.count)]) }
            .joined(separator: separator)
    }

    static func correcting(_ old: String, to new: String) -> Bool {
        abs(new.count - old.count) == 1 && new.last == old.last && !new.hasPrefix(old) && !old.hasPrefix(new)
    }
}
