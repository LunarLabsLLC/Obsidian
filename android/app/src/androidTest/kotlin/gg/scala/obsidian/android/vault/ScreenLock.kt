package gg.scala.obsidian.android.vault

import android.app.KeyguardManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.rules.ExternalResource

/**
 * @author Luna
 * @date 2026-12-12
 */
class ScreenLock : ExternalResource() {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val keyguard =
        instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
    private var ours = false
    private var pin = PIN

    override fun before() {
        shell("wm dismiss-keyguard")
        if (keyguard.isDeviceSecure) return
        set()
    }

    override fun after() {
        if (ours) remove()
    }

    fun isSet(): Boolean = keyguard.isDeviceSecure

    fun set() {
        shell("locksettings set-pin $pin")
        assertTrue("the test could not set a screen lock", keyguard.isDeviceSecure)
        ours = true
    }

    fun change(next: String) {
        shell("locksettings set-pin --old $pin $next")
        pin = next
    }

    fun remove() {
        shell("locksettings clear --old $pin")
        ours = false
    }

    fun authenticate() {
        val answer = shell("locksettings verify --old $pin")
        assertTrue("the screen lock refused the test PIN: $answer", answer.contains("verified"))
    }

    fun awaitPrompt() {
        val deadline = SystemClock.uptimeMillis() + PROMPT_MILLIS
        while (!shell("dumpsys window windows").contains("BiometricPrompt")) {
            assertTrue("no system prompt appeared", SystemClock.uptimeMillis() < deadline)
            SystemClock.sleep(POLL_MILLIS)
        }
        SystemClock.sleep(SETTLE_MILLIS)
    }

    fun answerPrompt() {
        awaitPrompt()
        shell("input text $pin")
        shell("input keyevent KEYCODE_ENTER")
    }

    fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(command),
        ).bufferedReader().use { it.readText() }

    private companion object {
        const val PIN = "1234"
        const val PROMPT_MILLIS = 15_000L
        const val POLL_MILLIS = 200L
        const val SETTLE_MILLIS = 1_500L
    }
}
