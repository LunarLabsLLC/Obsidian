package gg.scala.obsidian.android.vault

import android.app.KeyguardManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.rules.ExternalResource
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask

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
        if (keyguard.isDeviceSecure) unlockDevice() else set()
    }

    override fun after() {
        if (ours) remove()
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
    }

    fun isSet(): Boolean = keyguard.isDeviceSecure

    fun set() {
        shell("locksettings set-pin $pin")
        assertTrue("the test could not set a screen lock", keyguard.isDeviceSecure)
        ours = true
        unlockDevice()
    }

    fun change(next: String) {
        shell("locksettings set-pin --old $pin $next")
        pin = next
        unlockDevice()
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
        while (!promptShown()) {
            assertTrue("no system prompt appeared", SystemClock.uptimeMillis() < deadline)
            SystemClock.sleep(POLL_MILLIS)
        }
        SystemClock.sleep(SETTLE_MILLIS)
    }

    fun answerPromptsUntil(done: () -> Boolean, answer: () -> Unit = ::typePin) {
        val deadline = SystemClock.uptimeMillis() + CONFIRM_MILLIS
        var answered: String? = null
        var answeredAt = 0L
        while (!done()) {
            assertTrue("the prompted step did not finish", SystemClock.uptimeMillis() < deadline)
            val shown = promptWindow()
            val waiting = shown == answered && SystemClock.uptimeMillis() - answeredAt < RETRY_MILLIS
            if (shown == null || waiting) {
                SystemClock.sleep(POLL_MILLIS)
                continue
            }
            SystemClock.sleep(SETTLE_MILLIS)
            answer()
            answered = shown
            answeredAt = SystemClock.uptimeMillis()
        }
    }

    fun <T> confirm(step: () -> T): T = confirmWith(::typePin, step)

    fun <T> confirmWith(answer: () -> Unit, step: () -> T): T {
        val run = FutureTask(step).also { Thread(it).start() }
        answerPromptsUntil(run::isDone, answer)
        return try {
            run.get()
        } catch (failed: ExecutionException) {
            throw failed.cause ?: failed
        }
    }

    fun lockDevice() {
        shell("settings put secure lock_screen_lock_after_timeout 0")
        shell("input keyevent KEYCODE_SLEEP")
        awaitDeviceLocked(true)
        shell("settings delete secure lock_screen_lock_after_timeout")
    }

    fun unlockDevice() {
        SystemClock.sleep(SETTLE_MILLIS)
        repeat(UNLOCK_TRIES) {
            if (!keyguard.isDeviceLocked) return
            shell("input keyevent KEYCODE_WAKEUP")
            SystemClock.sleep(KEYGUARD_MILLIS)
            shell("wm dismiss-keyguard")
            SystemClock.sleep(KEYGUARD_MILLIS)
            typePin()
            SystemClock.sleep(KEYGUARD_MILLIS)
        }
        awaitDeviceLocked(false)
    }

    private fun awaitDeviceLocked(locked: Boolean) {
        val deadline = SystemClock.uptimeMillis() + PROMPT_MILLIS
        while (keyguard.isDeviceLocked != locked) {
            assertTrue("the device did not become locked=$locked", SystemClock.uptimeMillis() < deadline)
            SystemClock.sleep(POLL_MILLIS)
        }
    }

    private fun typePin() {
        shell("input text $pin")
        shell("input keyevent KEYCODE_ENTER")
    }

    private fun promptShown(): Boolean = promptWindow() != null

    private fun promptWindow(): String? =
        PROMPT_WINDOW.find(shell("dumpsys window windows"))?.groupValues?.get(1)

    fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(command),
        ).bufferedReader().use { it.readText() }

    private companion object {
        const val PIN = "1234"
        const val PROMPT_MILLIS = 15_000L
        const val CONFIRM_MILLIS = 90_000L
        const val UNLOCK_TRIES = 3
        const val KEYGUARD_MILLIS = 3_000L
        const val RETRY_MILLIS = 8_000L
        val PROMPT_WINDOW = Regex("""Window\{(\w+) u\d+ BiometricPrompt\}""")
        const val POLL_MILLIS = 200L
        const val SETTLE_MILLIS = 1_500L
    }
}
