import Foundation
import ObsidianVault

enum Messages {
    static let clipboardSeconds = Int(Clipboard.clearAfter)

    static func copied(_ label: String) -> String {
        #if os(iOS)
        "\(label) copied. iOS clears it after \(clipboardSeconds) seconds and keeps it off your other devices."
        #else
        "\(label) copied. Obsidian clears it in \(clipboardSeconds) seconds while it runs."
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

    static let recoveryKeyPrompt = "14 groups of 4 characters"
    static let recoveryKeyHint = "56 characters in 14 groups. Hyphens are added for you, and O is read as zero."
    static let recoveryKeyMistyped =
        "This Recovery Key has a mistyped character. Compare each group with the copy you saved."
    static let recoveryKeyOfAnotherVault =
        "This looks like a valid Recovery Key, but it does not open this vault. Use the one you saved for the vault on this device."
    static let recoveryKeyTailWrong =
        "That does not match your Recovery Key. Check the last group in the copy you saved."
    static let recoveryUnlockFailed = "Obsidian could not open this vault. Try again."
    static let passwordChanged = "Master password changed."

    static func biometricsOff(_ biometry: Biometry?, enrolled: Bool) -> String {
        let name = biometry?.name ?? "Biometric"
        let changed = "\(biometry?.name ?? "biometrics") or the passcode on this device"
        guard enrolled else { return "\(name) unlock was turned off because \(changed) changed." }
        return """
        \(name) unlock was turned off because its key is no longer on this device. \
        That happens when \(changed) changes.
        """
    }

    static func wrongPassword(recoveryKey: Bool) -> String {
        var text = "That password did not unlock this vault."
        #if os(macOS)
        text += " Check Caps Lock and your keyboard layout."
        #endif
        if recoveryKey {
            text += " If you have forgotten it, use your Recovery Key."
        }
        return text
    }

    static func passwordNotChanged(_ error: Error, biometry: Biometry?) -> String {
        let name = biometry?.name ?? "Biometric unlock"
        switch error {
        case DeviceKeyError.Cancelled:
            return "Your master password was not changed. Confirm with \(name) to save it."
        case DeviceKeyError.Unavailable:
            return "Your master password was not changed. Saving it needs \(name), which is unavailable right now."
        case ObsidianError.NoMasterPassword, ObsidianError.NotEnrolled:
            return """
            Your master password was not changed, because this vault does not allow it after a Recovery Key unlock. \
            Your Recovery Key still opens it.
            """
        default:
            return "Your master password was not changed. Try again."
        }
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
            case .Invalidated: return "\(name) no longer opens this vault. Type your master password to unlock."
            case .Unavailable: return "\(name) is unavailable on this device. Type your master password to unlock."
            case .Failed: return "\(name) failed. Type your master password to unlock."
            }
        }
        if let error = error as? ObsidianError {
            switch error {
            case .WrongCredential:
                return wrongPassword(recoveryKey: false)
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
            case .biometricKeyCleanupFailed:
                return "Biometric unlock is off. Obsidian could not remove the unused key from Keychain."
            case .noValue: return "That field holds no text to copy."
            }
        }
        return "Obsidian could not finish that."
    }
}
