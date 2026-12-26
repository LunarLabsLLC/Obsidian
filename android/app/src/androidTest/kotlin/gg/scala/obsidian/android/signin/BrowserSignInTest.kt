package gg.scala.obsidian.android.signin

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Bundle
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.ui.checkSavedRecoveryKey
import gg.scala.obsidian.android.ui.obsidianActivityIntent
import gg.scala.obsidian.android.ui.press
import gg.scala.obsidian.android.ui.shownRecoveryKey
import gg.scala.obsidian.android.ui.unlockShown
import gg.scala.obsidian.android.ui.unlockWith
import gg.scala.obsidian.android.vault.VaultSession
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

/**
 * @author Luna
 * @date 2026-12-25
 */
@RunWith(AndroidJUnit4::class)
class BrowserSignInTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val directory = File(app.filesDir, "browser-sign-in")
    private val requested = CopyOnWriteArrayList<String>()
    private val opened = CopyOnWriteArrayList<String>()

    private val transport = object : SyncTransport {
        override fun send(request: SyncRequest): SyncResponse {
            requested += request.url
            return when {
                request.url.endsWith("/connect/obsidian/token") ->
                    SyncResponse(200.toUShort(), """{"token":"body.signature"}""".toByteArray())
                requested.size == 2 -> SyncResponse(200.toUShort(), NEW_ACCOUNT)
                else -> throw SyncTransportException.Failed()
            }
        }
    }

    private val models = object : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(
            session = VaultSession(File(directory, "vault.sqlite").path, ALIAS, transport = transport),
            biometricsReady = { false },
            copyToClipboard = { _, _ -> },
            openBrowser = {
                opened += it
                true
            },
        ) as T
    }

    private val withTestSession = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
            if (activity is ObsidianActivity) {
                ViewModelProvider(activity, models)[VaultViewModel::class.java]
            }
        }

        override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    @Before
    fun startWithoutAVault() {
        directory.deleteRecursively()
        directory.mkdirs()
        app.registerActivityLifecycleCallbacks(withTestSession)
    }

    @After
    fun dropVault() {
        app.unregisterActivityLifecycleCallbacks(withTestSession)
        directory.deleteRecursively()
    }

    @Test
    fun onlyTheExactReturnAddressReachesTheApp() {
        assertEquals(listOf(BrowserReturnActivity::class.java.name), handlers(RETURN))
        for (foreign in listOf(
            "http://portal.lunarlabs.dev/connect/obsidian/done?code=1",
            "https://portal.lunarlabs.dev/connect/obsidian/done/more",
            "https://portal.lunarlabs.dev/connect/obsidian",
            "https://lunarlabs.dev/connect/obsidian/done",
            "https://portal.lunarlabs.dev.example.com/connect/obsidian/done",
            "obsidian://connect/obsidian/done",
        )) {
            assertEquals(foreign, emptyList<String>(), handlers(foreign))
        }
    }

    @Test
    fun aNewAccountComesBackFromTheBrowserAndASilentServerCanBeTriedAgain() =
        ActivityScenario.launch<ObsidianActivity>(obsidianActivityIntent()).use { scenario ->
            await("Continue with Moonstead")
            comeBack("?code=stray")
            await("Continue with Moonstead")
            assertTrue(requested.isEmpty())

            compose.onNodeWithText("Continue with Moonstead").performClick()
            await("Waiting for Moonstead")
            assertEquals(1, opened.size)
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            comeBack("?session=1")
            await("Waiting for Moonstead")
            assertTrue(requested.isEmpty())

            comeBack("?code=from-the-browser")
            await("Create your vault")
            compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
            compose.onAllNodes(hasSetTextAction())[1].performTextInput(PASSWORD)
            compose.press("Create vault")
            await("Save your recovery kit")
            compose.checkSavedRecoveryKey(compose.shownRecoveryKey())
            await("Try again")
            compose.onNodeWithText("Moonstead did not answer", substring = true).assertExists()

            compose.onNodeWithText("Cancel").performClick()
            await("Search all items")
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            compose.waitUntil(WAIT) { compose.unlockShown() }
            compose.unlockWith(PASSWORD)
            compose.waitUntil(WAIT) { shown("Try again") || shown("Continue with Moonstead") }
        }

    private fun comeBack(query: String) {
        app.startActivity(
            Intent(Intent.ACTION_VIEW, "$RETURN$query".toUri())
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .setPackage(app.packageName)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        compose.waitUntil(WAIT) { BrowserReturn.waiting.value == null }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
    }

    private fun handlers(url: String): List<String> = app.packageManager.queryIntentActivities(
        Intent(Intent.ACTION_VIEW, url.toUri())
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(app.packageName),
        0,
    ).map { it.activityInfo.name }

    private fun await(text: String) = compose.waitUntil(WAIT) { shown(text) }

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.browser-sign-in"
        const val PASSWORD = "correct horse battery staple"
        const val RETURN = "https://portal.lunarlabs.dev/connect/obsidian/done"
        const val WAIT = 60_000L
        val NEW_ACCOUNT = byteArrayOf(0xa2.toByte(), 0x65) + "state".toByteArray() +
            byteArrayOf(0x63) + "new".toByteArray() +
            byteArrayOf(0x66) + "ticket".toByteArray() +
            byteArrayOf(0x58, 0x20) + ByteArray(32) { 7 }
    }
}
