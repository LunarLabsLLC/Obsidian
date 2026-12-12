package gg.scala.obsidian.android.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.ObsidianActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class ClipboardTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val manager = context.getSystemService(ClipboardManager::class.java)

    @Test
    fun aCopiedSecretIsMarkedSensitiveAndClearsItselfAfterTheVaultLocks() {
        ActivityScenario.launch(ObsidianActivity::class.java).use { scenario ->
            Thread.sleep(SETTLE_MILLIS)
            val clipboard = SensitiveClipboard(manager, Handler(Looper.getMainLooper()))
            onTheMainThread { clipboard.copy("Password", "hunter2".toByteArray()) }
            Thread.sleep(SETTLE_MILLIS)

            assertEquals("the copied secret did not reach the clipboard", "hunter2", text())
            assertTrue(
                "the clip was not marked sensitive",
                manager.primaryClipDescription?.extras
                    ?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE) == true,
            )

            scenario.moveToState(Lifecycle.State.CREATED)
            Thread.sleep(SensitiveClipboard.CLEAR_AFTER_MILLIS + SLACK_MILLIS)
            scenario.moveToState(Lifecycle.State.RESUMED)
            Thread.sleep(SETTLE_MILLIS)

            assertNull("the copied secret was still on the clipboard", text())
        }
    }

    @Test
    fun somethingElseCopiedWhileObsidianIsOpenIsLeftAlone() {
        ActivityScenario.launch(ObsidianActivity::class.java).use {
            Thread.sleep(SETTLE_MILLIS)
            val clipboard = SensitiveClipboard(manager, Handler(Looper.getMainLooper()))
            onTheMainThread { clipboard.copy("Password", "hunter2".toByteArray()) }
            Thread.sleep(SETTLE_MILLIS)
            onTheMainThread {
                manager.setPrimaryClip(ClipData.newPlainText("Shopping list", "milk"))
            }
            Thread.sleep(SensitiveClipboard.CLEAR_AFTER_MILLIS + SLACK_MILLIS)

            assertEquals("the clipboard of another app was wiped", "milk", text())
        }
    }

    private fun text(): String? = manager.primaryClip?.getItemAt(0)?.text?.toString()

    private fun onTheMainThread(step: () -> Unit) {
        val done = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            try {
                step()
            } finally {
                done.countDown()
            }
        }
        done.await(10, TimeUnit.SECONDS)
    }

    private companion object {
        const val SETTLE_MILLIS = 3_000L
        const val SLACK_MILLIS = 5_000L
    }
}
