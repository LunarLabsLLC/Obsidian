package gg.scala.obsidian.android

import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.crypto.Cipher

/**
 * @author Luna
 * @date 2026-12-16
 */
object KeyPrompt : (Cipher) -> Boolean {
    private val main = Handler(Looper.getMainLooper())
    private var host: FragmentActivity? = null
    private var showing: Pair<BiometricPrompt, CompletableFuture<Boolean>>? = null
    private var title = UNLOCK_TITLE
    private var subtitle = UNLOCK_SUBTITLE

    fun attach(activity: FragmentActivity) {
        host = activity
    }

    fun detach(activity: FragmentActivity) {
        if (host !== activity) return
        cancel()
        host = null
    }

    fun ask(title: String, subtitle: String) {
        this.title = title
        this.subtitle = subtitle
    }

    fun cancel() {
        val (prompt, answer) = showing ?: return
        showing = null
        answer.complete(false)
        prompt.cancelAuthentication()
    }

    override fun invoke(cipher: Cipher): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) return false
        val answer = CompletableFuture<Boolean>()
        main.post { show(cipher, answer) }
        return try {
            answer.get(ANSWER_MINUTES, TimeUnit.MINUTES)
        } catch (_: TimeoutException) {
            main.post { if (showing?.second === answer) cancel() }
            false
        }
    }

    private fun show(cipher: Cipher, answer: CompletableFuture<Boolean>) {
        val activity = host?.takeIf { it.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) }
        if (activity == null) {
            answer.complete(false)
            return
        }
        cancel()
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
                    finish(answer, true)

                override fun onAuthenticationError(code: Int, message: CharSequence) =
                    finish(answer, false)
            },
        )
        showing = prompt to answer
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build(),
            BiometricPrompt.CryptoObject(cipher),
        )
    }

    private fun finish(answer: CompletableFuture<Boolean>, authenticated: Boolean) {
        if (showing?.second === answer) showing = null
        answer.complete(authenticated)
    }

    const val UNLOCK_TITLE = "Unlock Obsidian"
    const val UNLOCK_SUBTITLE = "Uses a key held in this device's keystore."
    const val CONFIRM_SUBTITLE = "Confirm with your fingerprint, face or screen lock."
    private const val ANSWER_MINUTES = 5L
}
