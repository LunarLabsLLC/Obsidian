import CryptoKit
import Foundation

struct PasswordGenerator {
    struct Options: Equatable {
        static let lengths = 8...64

        var length = 20
        var uppercase = true
        var digits = true
        var symbols = true
    }

    let options: Options
    let password: SymmetricKey?
    var revealed = false

    var text: String? {
        password?.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }
}

struct EditorDeparture {
    let vault: String?
    let proceed: (() -> Void)?
}
