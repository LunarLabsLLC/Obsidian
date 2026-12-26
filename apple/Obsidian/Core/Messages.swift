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

    static func noPassword(_ title: String) -> String {
        "\(title) has no password."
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
    static let maintenanceTitle = "Server maintenance"
    static let maintenanceDetail = "You can still receive updates. Changes you make stay on this device until they can sync."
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
        case ObsidianError.NoMasterPassword, ObsidianError.NotEnrolled, ObsidianError.CredentialTooWeak:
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
        case "note": return "Notes"
        case "email": return "Email"
        case "totp": return "One-time code"
        default: return field.replacingOccurrences(of: "-", with: " ").capitalized
        }
    }

    static func kind(_ kind: String) -> String {
        switch kind {
        case "login": return "Login"
        case "password": return "Password"
        case "note": return "Secure note"
        case "card": return "Card"
        case "identity": return "Identity"
        case "wifi": return "Wi-Fi"
        case "alias": return "Email alias"
        case "passkey": return "Passkey"
        case "document": return "Document"
        case "ssh-key": return "SSH key"
        case "api-credential": return "API credential"
        case "database": return "Database"
        case "server": return "Server"
        case "env-file": return ".env file"
        case "certificate": return "Certificate"
        case "license": return "Software licence"
        case "recovery-codes": return "Recovery codes"
        case "crypto-wallet": return "Crypto recovery phrase"
        default: return "Custom item"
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

    static func syncLinkFailure(_ error: Error, differentServer: Bool = false) -> String {
        switch error {
        case ObsidianError.NotAllowed where differentServer:
            return "This vault is already pinned to a different sync server."
        case ObsidianError.NotAllowed:
            return "This vault or server refused the sync request."
        case ObsidianError.InvalidInput:
            return "Check the sync server address and invitation."
        case ObsidianError.SyncTransport:
            return "Obsidian could not reach the sync server."
        case ObsidianError.SyncHttp(let status):
            return "The sync server returned HTTP \(status)."
        default:
            return describe(error, biometry: nil)
        }
    }

    static let backupScope = "Save a copy of your own vaults, including Trash."
    static let backupStillWorking = "Still working. Keep Obsidian open."

    static func backupRefused(_ refusal: BackupRefusal) -> String {
        switch refusal {
        case .noRecoveryKey: return "This vault has no Recovery Key. It can’t make an encrypted backup."
        case .unconfirmedRecoveryKey: return "Save and check your Recovery Key first."
        case .recoveryKeyUnconfirmedElsewhere:
            return "Confirm the new Recovery Key on the device that replaced it, then sync both devices before saving a backup."
        case .notMade: return "Couldn’t make the backup. Try again."
        case .notSaved: return "Couldn’t save the file here."
        }
    }

    static let restoreScope = "Review what this backup would add. Your existing items stay as they are."
    static let restoreUnseen = "Check your vault, then reopen the backup to see what’s left."
    static let restoreLinked = "Opening a backup isn’t available yet while this vault syncs with a server."

    static func restoreRefused(_ refusal: RestoreRefusal) -> String {
        switch refusal {
        case .unreadable: return "Couldn’t read this file. Choose it again."
        case .mistypedKey: return recoveryKeyMistyped
        case .unopened: return "This Recovery Key does not open the backup, or the file was changed."
        case .newer: return "Update Obsidian to open this backup."
        case .vaultLimit: return "This backup would exceed the account’s vault limit."
        case .linked: return restoreLinked
        case .notOpened: return "Couldn’t open the backup. Try again."
        case .notAdded: return "Couldn’t finish restoring. Check the vault before trying again."
        }
    }

    static func count(_ number: Int, _ noun: String) -> String {
        "\(number.formatted()) \(noun)\(number == 1 ? "" : "s")"
    }

    static func restoreTitle(_ counts: RestoreCounts, recounted: Bool) -> String {
        if counts.addsNothing {
            return counts.already == 0 ? "This backup is empty" : "Nothing new in this backup"
        }
        return recounted ? "Your vault changed. Review the new numbers." : "Review the backup"
    }

    static func restoreHeadline(_ counts: RestoreCounts) -> String {
        if counts.added > 0 { return count(counts.added, "item") }
        if counts.vaults > 0 { return count(counts.vaults, "vault") }
        return count(counts.folders, "folder")
    }

    static func restoreAlreadyHere(_ counts: RestoreCounts) -> String {
        counts.already == 1 ? "1 item is already here." : "All \(count(counts.already, "item")) are already here."
    }

    static func restoreCreates(_ counts: RestoreCounts) -> [String] {
        [
            counts.vaults > 0 ? count(counts.vaults, "new vault") : nil,
            counts.folders > 0 ? count(counts.folders, "new folder") : nil,
        ].compactMap { $0 }
    }

    static func restoreDetails(_ counts: RestoreCounts) -> String {
        var parts = restoreCreates(counts)
        if counts.trashed > 0 {
            let verb = counts.trashed == 1 ? "goes" : "go"
            parts.append("\(counts.trashed.formatted()) of the \(count(counts.added, "item")) \(verb) to Trash")
        }
        return parts.joined(separator: " · ")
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
            case .secretKeyNotSaved:
                return "Obsidian could not keep your Secret Key on this device. Try again."
            case .noSecretKey:
                return "Your Secret Key is no longer on this device. Use your Recovery Key to unlock this vault."
            case .noValue: return "That field holds no text to copy."
            }
        }
        return "Obsidian could not finish that."
    }
}
