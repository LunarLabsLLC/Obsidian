package gg.scala.obsidian.android.ui.devices

import android.content.res.Configuration
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.backup.BackupDocument
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.VaultActions
import gg.scala.obsidian.android.ui.inertActions
import gg.scala.obsidian.android.ui.press
import gg.scala.obsidian.android.ui.screen.devices.DevicesActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.vault.VaultSession
import gg.scala.obsidian.ffi.ObsidianException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch

/**
 * @author Luna
 * @date 2026-12-28
 */
@RunWith(AndroidJUnit4::class)
class DevicesFlowTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val file = File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "devices-flow.sqlite")
    private var window by mutableStateOf(portrait)
    private lateinit var vault: LinkedVault
    private lateinit var model: VaultViewModel

    @Before
    fun openALinkedVault() {
        deleteVault()
        val session = VaultSession(file.path, "gg.scala.obsidian.devices.test")
        session.create(PASSWORD.toByteArray())
        session.confirmRecoveryKey()
        session.lock()
        vault = LinkedVault(session)
        compose.runOnUiThread { model = VaultViewModel(vault, { false }, { _, _ -> }) }
        val devices = DevicesActions(
            open = model::openDevices,
            leave = model::leaveDevices,
            askToRemove = model::askToRemoveDevice,
            remove = model::removeDevice,
            showNewKit = model::showNewKit,
            checkKit = model::checkKit,
            lastFour = model::lastFour,
            confirmKit = model::confirmKit,
        )
        compose.setContent {
            val state by model.ui.collectAsStateWithLifecycle()
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window)) {
                CompositionLocalProvider(
                    LocalConfiguration provides Configuration(LocalConfiguration.current).apply {
                        screenWidthDp = window.width.value.toInt()
                    },
                ) {
                    ObsidianTheme { ObsidianApp(state, actions(devices), ZoneOffset.UTC) }
                }
            }
        }
        compose.runOnUiThread { model.start() }
        unlock()
    }

    @After
    fun closeTheVault() {
        vault.held?.countDown()
        compose.runOnUiThread { model.onCleared() }
        deleteVault()
    }

    @Test
    fun removingADeviceSurvivesRotationAndEndsWithACheckedKit() {
        openDevices()
        compose.press("Remove Sample laptop")
        typePassword()
        rotate()
        compose.press("Remove device")
        shows("Save your new recovery kit")
        compose.onNodeWithText("New Recovery Key", substring = true).performScrollTo().assertIsDisplayed()
        rotate()
        compose.press("I already saved it")
        shows("Check your recovery kit")
        compose.onNodeWithContentDescription("Last four characters").performTextInput("8v6n")
        rotate()
        compose.onNodeWithContentDescription("Last four characters").assertTextEquals("8V6N")
        typePassword()
        compose.press("Confirm")
        shows("This is your only device. If you lose it, you need your recovery kit to open your account.")
        assertEquals("", vault.pending)
    }

    @Test
    fun aWrongPasswordAndALostConnectionKeepTheDevice() {
        openDevices()
        compose.press("Remove Sample laptop")
        vault.refusal = ObsidianException.WrongCredential()
        typePassword()
        compose.press("Remove device")
        shows("That master password did not match. Try again.")
        vault.refusal = ObsidianException.SyncTransport()
        compose.press("Remove device")
        shows("Obsidian could not finish this. Check your connection and try again.")
        vault.refusal = null
        compose.press("Try again")
        shows("Save your new recovery kit")
    }

    @Test
    fun theRemovalCannotBeLeftWhileItRunsButALockHidesIt() {
        val held = CountDownLatch(1)
        vault.held = held
        openDevices()
        compose.press("Remove Sample laptop")
        typePassword()
        compose.press("Remove device")
        shows("Keep Obsidian open until this is done.")
        compose.onNodeWithText("Removing device").assertIsNotEnabled()
        compose.onNodeWithText("Cancel").assertDoesNotExist()
        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }
        compose.onNodeWithText("Removing device").assertIsDisplayed()

        compose.runOnUiThread { model.leftForeground() }
        held.countDown()
        compose.waitUntil(WAIT) { model.ui.value.route == Route.UNLOCK }
        assertNull(model.ui.value.devices)

        unlock()
        shows("Removal not finished")
        compose.press("Try again Sample laptop")
        typePassword()
        compose.press("Remove device")
        shows("Save your new recovery kit")
    }

    @Test
    fun aLockWhileTheKitIsShownOrCheckedDropsItAndTheChosenFileIsWrittenAfterTheUnlock() {
        openDevices()
        compose.press("Remove Sample laptop")
        typePassword()
        compose.press("Remove device")
        shows("Save your new recovery kit")
        compose.runOnUiThread { model.leftForeground() }
        compose.waitUntil(WAIT) { model.ui.value.route == Route.UNLOCK }
        compose.onNodeWithText(LinkedVault.NEW_KEY.take(4), substring = true).assertDoesNotExist()

        var written: String? = null
        compose.runOnUiThread {
            model.kitLocationChosen(object : BackupDocument {
                override fun write(sealed: ByteArray): String {
                    written = sealed.decodeToString()
                    return "kit"
                }

                override fun discardIfEmpty() = Unit
            })
        }
        unlock()
        shows("Check your recovery kit")
        assertTrue(written.orEmpty().contains(LinkedVault.NEW_KEY))
        compose.runOnUiThread { model.leftForeground() }
        compose.waitUntil(WAIT) { model.ui.value.route == Route.UNLOCK }
        unlock()
        shows("Your new recovery kit is not saved yet. Your old Recovery Key no longer opens your account.")
        compose.press("Save recovery kit")
        shows("This kit replaces your old one. Only the Recovery Key in it is new.")
    }

    private fun actions(devices: DevicesActions): VaultActions = inertActions(
        password = model::password,
        openSettings = model::openSettings,
        closeSettings = model::closeSettings,
        devices = devices,
    )

    private fun openDevices() {
        compose.runOnUiThread { model.openSettings() }
        shows("Devices")
        compose.press("Devices")
        shows("Sample laptop")
    }

    private fun typePassword() =
        compose.onNode(hasSetTextAction() and hasContentDescription("Master password"))
            .performScrollTo()
            .performTextInput(PASSWORD)

    private fun rotate() = compose.runOnIdle { window = DpSize(window.height, window.width) }

    private fun unlock() {
        compose.waitUntil(WAIT) { model.ui.value.route == Route.UNLOCK }
        compose.runOnUiThread {
            model.password(PASSWORD)
            model.unlockWithPassword()
        }
        compose.waitUntil(WAIT) { !model.ui.value.busy && model.ui.value.route in setOf(Route.LIST, Route.DEVICES) }
    }

    private fun shows(text: String) = compose.waitUntil(WAIT) {
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }

    private fun deleteVault() {
        file.parentFile?.listFiles { found -> found.name.startsWith(file.name) }?.forEach(File::delete)
    }

    private companion object {
        const val PASSWORD = "correct horse battery staple"
        const val WAIT = 60_000L
        val portrait = DpSize(412.dp, 915.dp)
    }
}
