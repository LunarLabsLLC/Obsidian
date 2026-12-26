package gg.scala.obsidian.android.signin

enum class BrowserStep {
    READY,
    WAITING,
    UNANSWERED,
}

/**
 * @author Luna
 * @date 2026-12-25
 */
data class SignInState(
    val server: String? = null,
    val signUpOpen: Boolean = true,
    val step: BrowserStep = BrowserStep.READY,
    val address: String = "",
    val selfHosted: Boolean = true,
    val checked: SelfHosted? = null,
    val accountId: String = "",
    val secretKey: String = "",
    val secretKeyShown: Boolean = false,
    val retry: Boolean = false,
) {
    val hosted: Boolean get() = server == null

    val serverName: String get() = server?.let(::hostOf) ?: MOONSTEAD

    fun atWelcome() = SignInState(server = server, signUpOpen = signUpOpen)
}

/**
 * @author Luna
 * @date 2026-12-25
 */
data class SelfHosted(val url: String, val signUpOpen: Boolean) {
    val host: String get() = hostOf(url)
}

/**
 * @author Luna
 * @date 2026-12-25
 */
data class AccountKit(val accountId: String, val secretKey: String)

const val MOONSTEAD = "Moonstead"

internal fun hostOf(url: String): String = url.removePrefix("https://").trimEnd('/')
