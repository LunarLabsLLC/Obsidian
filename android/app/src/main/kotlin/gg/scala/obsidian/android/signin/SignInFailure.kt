package gg.scala.obsidian.android.signin

import gg.scala.obsidian.android.Field
import gg.scala.obsidian.ffi.ObsidianException

/**
 * @author Luna
 * @date 2026-12-25
 */
internal data class SignInFailure(val message: String, val field: Field? = null, val retry: Boolean = false)

private const val TOO_MANY_REQUESTS = 429
private const val SERVER_ERROR = 500

internal const val ACCOUNT_HAS_VAULT = "This Moonstead account already has a vault. This vault stays on this " +
    "device. To sync it, use another account the next time you unlock."

internal fun unanswered(state: SignInState): String = if (state.hosted) {
    "Moonstead did not answer.\nCheck your connection and try again."
} else {
    unanswered(state.serverName)
}

private fun unanswered(host: String) = "$host did not answer.\nCheck the address and your connection."

internal fun signUpClosed(host: String) =
    "$host does not accept new accounts. Ask the person who runs it, or change the instance."

internal fun signInFailure(refused: ObsidianException, state: SignInState): SignInFailure? = when (refused) {
    is ObsidianException.SyncTransport -> SignInFailure(unanswered(state), retry = true)
    is ObsidianException.SyncHttp -> when {
        refused.status.toInt() == TOO_MANY_REQUESTS ->
            SignInFailure("Too many sign-in attempts. Wait a few minutes, then try again.", retry = true)
        refused.status.toInt() >= SERVER_ERROR -> SignInFailure(unanswered(state), retry = true)
        else -> null
    }
    is ObsidianException.WrongCredential -> SignInFailure(
        "Sign-in was refused. The " + (if (state.hosted) "" else "Account ID, ") +
            "master password or Secret Key is incorrect. Obsidian does not say which one.",
    )
    is ObsidianException.SecretKeyMismatch -> SignInFailure(
        if (state.hosted) {
            "This Secret Key is mistyped or belongs to another account. Compare it with the kit of the " +
                "account you signed in with."
        } else {
            "This Secret Key is mistyped or belongs to another account. Compare it with your recovery kit."
        },
        Field.SECRET_KEY,
    )
    is ObsidianException.InvalidInput -> SignInFailure(
        "An Account ID has 32 characters. Copy it from the Account ID line of your recovery kit.",
        Field.ACCOUNT_ID,
    ).takeUnless { state.hosted }
    else -> null
}

internal fun kitFailure(refused: ObsidianException): String = when (refused) {
    is ObsidianException.KitForAnotherAccount -> "This kit belongs to another account."
    else -> "This is not the QR code of an Obsidian recovery kit."
}

internal fun kitOfAnotherServer(name: String) =
    "This kit is for $name. Go back and change the instance first."

internal fun addressFailure(refused: ObsidianException, address: String): SignInFailure? {
    val host = hostOf(address)
    return when (refused) {
        is ObsidianException.InsecureAddress -> SignInFailure(
            "This address starts with http://, so the connection would not be encrypted.\n" +
                "Obsidian needs an https:// address.",
            Field.ADDRESS,
        )
        is ObsidianException.InvalidInput -> SignInFailure(
            "Enter an HTTPS address, such as https://vault.example.com.",
            Field.ADDRESS,
        )
        is ObsidianException.NotObsidianServer ->
            SignInFailure("$host answered, but it is not an Obsidian server.", Field.ADDRESS)
        is ObsidianException.HostedServerRefused ->
            SignInFailure("$host uses an account system that this app does not support.", Field.ADDRESS)
        is ObsidianException.Unsupported -> SignInFailure(
            "$host runs a version this app cannot use. Update Obsidian, or ask the person who runs " +
                "the server to update it.",
            Field.ADDRESS,
        )
        is ObsidianException.SyncTransport, is ObsidianException.SyncHttp ->
            SignInFailure(unanswered(host), Field.ADDRESS)
        else -> null
    }
}
