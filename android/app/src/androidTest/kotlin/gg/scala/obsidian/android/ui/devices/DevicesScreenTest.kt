package gg.scala.obsidian.android.ui.devices

import android.content.res.Configuration
import android.view.WindowManager
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.devices.DevicesStep
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.devices.LinkedVault.Companion.laptop
import gg.scala.obsidian.android.ui.devices.LinkedVault.Companion.phone
import gg.scala.obsidian.android.ui.inertActions
import gg.scala.obsidian.android.ui.press
import gg.scala.obsidian.android.ui.screen.devices.DevicesActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.DeviceJoin
import gg.scala.obsidian.ffi.SignInReplaced
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-28
 */
@RunWith(AndroidJUnit4::class)
class DevicesScreenTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private var state by mutableStateOf(VaultUiState(route = Route.SETTINGS))
    private var window by mutableStateOf(DpSize(412.dp, 915.dp))
    private var fontScale by mutableStateOf(1f)
    private val calls = mutableListOf<String>()
    private val unnamed = phone.copy(
        deviceId = "90d4b7e2",
        thisDevice = false,
        joinedBy = DeviceJoin.RECOVERY,
        addedAtEntry = 0u,
        name = null,
        addedOn = null,
    )
    private val listed = DevicesState(
        devices = listOf(unnamed, laptop, phone),
        server = LinkedVault.SERVER,
        accountId = "a734029c81df4b029e51f6a06b7c1e32",
    )

    @Test
    fun settingsShowsDevicesOnlyWhenTheVaultCanManageThem() {
        compose.setContent { App() }
        compose.onNodeWithText("Encrypted backup").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Devices").assertDoesNotExist()
        compose.onNodeWithText("Add a device").assertDoesNotExist()
        compose.runOnIdle { state = state.copy(devicesOffered = true) }
        compose.press("Devices")
        compose.runOnIdle { assertEquals(listOf("open"), calls) }
    }

    @Test
    fun everyActionIsReachableInEverySizeWithLargeText() {
        val warned = listed.copy(signInReplaced = SignInReplaced(listOf(laptop.deviceId), emptyList()), keyReplaced = true)
        val kit = listed.copy(step = DevicesStep.KIT, target = laptop, recoveryKey = LinkedVault.NEW_KEY)
        val screens = listOf(
            listed to listOf("Remove Sample laptop" to "ask 7b02d3f8", "Remove Unnamed device, ID 90d4 b7e2" to "ask 90d4b7e2"),
            listed.copy(unfinished = laptop.deviceId) to listOf("Try again Sample laptop" to "ask 7b02d3f8"),
            listed.copy(kitPending = true) to listOf("Save recovery kit" to "kit"),
            listed.copy(step = DevicesStep.REMOVE, target = laptop) to listOf("Remove device" to "remove"),
            kit to listOf("Save recovery kit" to "save", "I already saved it" to "check"),
            kit.copy(step = DevicesStep.CHECK_KIT, lastFour = "8V6N") to
                listOf("Confirm" to "confirm", "Show the kit again" to "leave"),
            kit.copy(step = DevicesStep.KEY_REPLACED) to
                listOf("Get a new Recovery Key" to "replace", "I have the newest key" to "leave"),
            kit.copy(step = DevicesStep.ALREADY_REMOVED) to listOf("Back to devices" to "leave"),
            kit.copy(step = DevicesStep.NOT_REMOVED) to listOf("Back to devices" to "leave"),
            kit.copy(step = DevicesStep.REMOVED_WITH_OLD_PASSWORD, kitPending = true) to
                listOf("Show the new recovery kit" to "kit"),
            warned to listOf("Remove Sample laptop" to "ask 7b02d3f8"),
        )
        compose.setContent { App() }
        for (size in listOf(DpSize(320.dp, 600.dp), DpSize(412.dp, 915.dp), DpSize(915.dp, 412.dp), DpSize(1280.dp, 800.dp))) {
            for (scale in listOf(1f, 2f)) for ((shown, actions) in screens) {
                compose.runOnIdle {
                    window = size
                    fontScale = scale
                    state = VaultUiState(route = Route.DEVICES, devices = shown, password = "typed")
                    calls.clear()
                }
                actions.forEach { (label, _) ->
                    compose.press(label)
                    compose.onNode(hasClickAction() and (hasText(label) or hasContentDescription(label))).assertIsDisplayed()
                }
                compose.runOnIdle { assertEquals("${shown.step} $size $scale", actions.map { it.second }, calls) }
            }
        }
    }

    @Test
    fun aWarningEndsOnlyAfterASecondAnswer() {
        state = VaultUiState(
            route = Route.DEVICES,
            devices = listed.copy(
                devices = listOf(unnamed, laptop.copy(removedAtEntry = 4u), phone),
                signInReplaced = SignInReplaced(emptyList(), listOf(laptop.deviceId)),
            ),
        )
        compose.setContent { App() }
        compose.onNodeWithText("Check your devices").assertIsDisplayed()
        compose.onNodeWithText(
            "The sign-in data names Sample laptop, which is already removed. If you still use it, log in on it again.",
        ).assertIsDisplayed()
        compose.press("I know all these devices")
        compose.press("Go back")
        compose.runOnIdle { assertEquals(emptyList<String>(), calls) }
        compose.press("I know all these devices")
        compose.press("End warning")
        compose.runOnIdle { assertEquals(listOf("end"), calls) }
        compose.press("I know all these devices")
        compose.runOnIdle { state = state.copy(devices = listed) }
        compose.onNodeWithText("End this warning?").assertDoesNotExist()
    }

    @Test
    fun everyStepAndTheDialogRefuseScreenCapture() {
        val warned = listed.copy(signInReplaced = SignInReplaced(listOf(laptop.deviceId), emptyList()))
        compose.setContent { ObsidianTheme { ObsidianApp(state, inertActions(), ZoneOffset.UTC) } }
        assertEveryWindowIsSecure("settings", 1)
        for (step in DevicesStep.entries) {
            compose.runOnIdle {
                state = VaultUiState(
                    route = Route.DEVICES,
                    devices = warned.copy(step = step, target = laptop, recoveryKey = LinkedVault.NEW_KEY),
                )
            }
            assertEveryWindowIsSecure("$step", 1)
        }
        compose.runOnIdle { state = VaultUiState(route = Route.DEVICES, devices = warned) }
        compose.press("I know all these devices")
        compose.onNodeWithText("End this warning?").assertIsDisplayed()
        assertEveryWindowIsSecure("dialog", 2)
    }

    private fun assertEveryWindowIsSecure(shown: String, windows: Int) = compose.runOnIdle {
        val secure = WindowInspector.getGlobalWindowViews().map {
            (it.layoutParams as WindowManager.LayoutParams).flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        }
        assertEquals(shown, List(windows) { true }, secure)
    }

    @Composable
    private fun App() = DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window)) {
        CompositionLocalProvider(
            LocalDensity provides Density(LocalDensity.current.density, fontScale),
            LocalConfiguration provides Configuration(LocalConfiguration.current).apply {
                screenWidthDp = window.width.value.toInt()
            },
        ) {
            ObsidianTheme {
                ObsidianApp(
                    state,
                    inertActions(
                        devices = DevicesActions(
                            open = { calls += "open" },
                            leave = { calls += "leave" },
                            askToRemove = { calls += "ask ${it.deviceId}" },
                            remove = { calls += "remove" },
                            endWarning = { calls += "end" },
                            replaceRecoveryKey = { calls += "replace" },
                            showNewKit = { calls += "kit" },
                            saveKit = { calls += "save" },
                            checkKit = { calls += "check" },
                            confirmKit = { calls += "confirm" },
                        ),
                    ),
                    ZoneOffset.UTC,
                )
            }
        }
    }
}
