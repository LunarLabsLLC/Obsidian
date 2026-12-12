import Foundation
import ObsidianVault

enum Messages {
    static let clipboardSeconds = Int(Clipboard.clearAfter)

    static func copied(_ label: String) -> String {
        #if os(iOS)
        "\(label) copied. iOS clears it after \(clipboardSeconds) seconds and keeps it off your other devices."
        #else
        "\(label) copied. Obsidian clears it after \(clipboardSeconds) seconds while it runs, and keeps it off your other devices."
        #endif
    }

    static func saved(_ title: String) -> String {
        "\(title.isEmpty ? "Item" : title) saved."
    }

    static func revealFailed(_ field: String) -> String {
        "Obsidian could not read the \(label(for: field).lowercased())."
    }

    static func biometryFailed(_ biometry: Biometry) -> String {
        "Obsidian could not set up \(biometry.name) unlock on this device. Your master password still unlocks the vault."
    }

    static func label(for field: String) -> String {
        switch field {
        case "username": return "Username"
        case "password": return "Password"
        case "url": return "Website"
        case "note": return "Note"
        case "email": return "Email"
        case "totp": return "One-time code"
        default: return field.replacingOccurrences(of: "-", with: " ").capitalized
        }
    }

    static let passwordRule = "At least 12 characters, rated Good or Strong. Several unrelated words work well."

    static func passwordRefused(_ strength: PasswordStrength) -> String {
        "This password is rated \(Messages.strength(strength)). Make it longer or add another unrelated word until it is rated Good."
    }

    static func strength(_ strength: PasswordStrength) -> String {
        switch strength {
        case .weak: return "Weak"
        case .fair: return "Fair"
        case .strong: return "Good"
        case .veryStrong: return "Strong"
        }
    }

    static func describe(_ error: Error, biometry: Biometry?) -> String {
        let name = biometry?.name ?? "Biometric unlock"
        if let error = error as? DeviceKeyError {
            switch error {
            case .Cancelled: return "\(name) was cancelled. Type your master password to unlock."
            case .Invalidated: return "\(name) no longer opens this vault. Type your master password, then turn it on again."
            case .Unavailable: return "\(name) is unavailable on this device. Type your master password to unlock."
            case .Failed: return "\(name) failed. Type your master password to unlock."
            }
        }
        if let error = error as? ObsidianError {
            switch error {
            case .WrongCredential:
                return "That password did not unlock this vault. Check Caps Lock and your keyboard layout."
            case .PasswordTooWeak:
                return "That master password is too weak. Several unrelated words work well."
            case .InvalidInput:
                return "Give this item a title before you save it."
            case .AlreadyExists:
                return "A vault already exists on this device."
            case .Locked:
                return "The vault is locked."
            case .DeviceKey(let reason):
                return describe(reason, biometry: biometry)
            default:
                return "Obsidian could not finish that. \(error.localizedDescription)"
            }
        }
        if let error = error as? VaultSessionError {
            switch error {
            case .noRecoveryKey: return "This vault was created without a Recovery Key."
            case .noPersonalVault: return "This vault has no personal vault to save into."
            case .noValue: return "That field holds no text to copy."
            }
        }
        return "Obsidian could not finish that."
    }
}
