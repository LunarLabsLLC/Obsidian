import Foundation
import ObsidianVault

extension Messages {
    static let moonsteadSilent = "Moonstead did not answer. Check your connection and try again."
    static let secretKeyMismatch =
        "This Secret Key is mistyped or belongs to another account. Compare it with the kit of the account you signed in with."
    static let kitOfAnotherAccount = """
    This kit belongs to another account. Use the kit of the account you signed in with, \
    or go back and use another account.
    """
    static let notAKit = "This is not the QR code of an Obsidian recovery kit."
    static let accountIdLength =
        "An Account ID has 32 characters. Copy it from the Account ID line of your recovery kit."
    static let addressMissing = "Enter the server address."
    static let addressInsecure = """
    This address starts with http://, so the connection would not be encrypted. \
    Obsidian needs an https:// address.
    """
    static let addressMalformed = "Enter an HTTPS address, such as https://vault.example.org."
    static let tooManyAttempts = "Too many sign-in attempts. Wait a few minutes, then try again."
    static let noCamera = "Obsidian cannot use the camera. Type the keys from your recovery kit."

    private static let signUpWaits =
        "Your vault is on this device. Obsidian tries again the next time you unlock with your master password."

    static func kitOfAnotherServer(_ server: String) -> String {
        "This kit is for \(ServerName.shown(server)). Go back and change the instance first."
    }

    static func closedSignUp(_ server: String) -> String {
        "\(ServerName.host(of: server)) does not accept new accounts. Ask the person who runs it, or change the instance."
    }

    static func serverRefused(_ error: Error, server: String) -> String {
        let hosted = server == builtInServerUrl()
        let host = ServerName.host(of: server)
        switch error {
        case ObsidianError.SyncHttp(let status) where status == 429:
            return tooManyAttempts
        case ObsidianError.NotObsidianServer:
            return "\(host) answered, but it is not an Obsidian server."
        case ObsidianError.HostedServerRefused:
            return "\(host) uses an account system that this app does not support."
        case ObsidianError.Unsupported:
            return "\(host) runs a version this app cannot use. Update Obsidian, or ask the person who runs the server to update it."
        default:
            return hosted ? moonsteadSilent : "\(host) did not answer. Check the address and your connection."
        }
    }

    static func addressRefused(_ error: Error, address: String) -> String {
        switch error {
        case ObsidianError.InsecureAddress: return addressInsecure
        case ObsidianError.InvalidInput: return addressMalformed
        default: return serverRefused(error, server: address)
        }
    }

    static func signInFault(_ error: Error, server: String) -> SignInFault {
        switch error {
        case ObsidianError.WrongCredential:
            let parts = server == builtInServerUrl()
                ? "The master password or Secret Key"
                : "The Account ID, master password or Secret Key"
            return .password("Sign-in was refused. \(parts) is incorrect. Obsidian does not say which one.")
        case ObsidianError.SecretKeyMismatch: return .secretKey(secretKeyMismatch)
        case ObsidianError.InvalidInput: return .account(accountIdLength)
        case ObsidianError.AccountBlocked, ObsidianError.SecondFactorRequired, VaultSessionError.secretKeyNotSaved:
            return .server(describe(error, biometry: nil))
        default: return .server(serverRefused(error, server: server))
        }
    }

    static func signUpFailed(_ error: Error, server: String) -> String {
        switch error {
        case ObsidianError.HostedAccountExists, ObsidianError.HostedAccountMismatch:
            return """
            This Moonstead account already has a vault. This vault stays on this device. \
            To sync it, use another account the next time you unlock.
            """
        case ObsidianError.AccountBlocked, ObsidianError.SecondFactorRequired, VaultSessionError.noSecretKey:
            return describe(error, biometry: nil)
        case ObsidianError.SyncHttp(let status) where status == 429:
            return tooManyAttempts
        case ObsidianError.Unsupported:
            return "\(serverRefused(error, server: server)) \(signUpWaits)"
        case ObsidianError.SignInCancelled:
            return "Your account is not finished. \(signUpWaits)"
        default:
            return server == builtInServerUrl()
                ? "Moonstead did not answer, so your account is not finished. \(signUpWaits)"
                : "\(ServerName.host(of: server)) did not register your account. \(signUpWaits)"
        }
    }
}
