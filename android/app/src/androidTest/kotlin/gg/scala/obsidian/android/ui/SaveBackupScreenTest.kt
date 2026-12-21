package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.BackupFailure
import gg.scala.obsidian.android.backup.BackupState
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-20
 */
@RunWith(AndroidJUnit4::class)
class SaveBackupScreenTest {
    @get:Rule
    val compose = createComposeRule()

    private val state = mutableStateOf(VaultUiState(route = Route.SETTINGS))
    private var made = 0

    @Test
    fun settingsOpensSaveAndEveryOutcomeSaysWhatHappened() {
        val actions = inertActions(
            openBackup = { show(BackupState()) },
            leaveBackup = { state.value = VaultUiState(route = Route.SETTINGS) },
            makeBackup = { made++ },
        )
        compose.setContent {
            ObsidianTheme { ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC) }
        }

        compose.onNodeWithText("Encrypted backup").performScrollTo().performClick()
        compose.onNodeWithText(LEFT_OUT).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Save backup").performScrollTo().performClick()
        compose.runOnIdle { assertEquals(1, made) }

        show(BackupState(BackupStep.WRITING))
        compose.onNodeWithText("Saving backup…").performScrollTo().assertIsNotEnabled()
        compose.onNodeWithText("Backup saved").assertDoesNotExist()
        compose.onNodeWithText("Cancel").assertDoesNotExist()

        show(BackupState(failure = BackupFailure.NOT_WRITTEN))
        compose.onNodeWithText("Couldn’t save the file here.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Choose another location").performScrollTo().performClick()
        compose.runOnIdle { assertEquals(2, made) }

        show(BackupState(BackupStep.NO_KEY))
        compose.onNodeWithText("Save backup").assertDoesNotExist()

        show(BackupState(BackupStep.SAVED, fileName = "renamed (1).obsidian"))
        compose.onNodeWithText("renamed (1).obsidian").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(LEFT_OUT).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Done").performScrollTo().performClick()
        compose.onNodeWithText("Encrypted backup").assertExists()
    }

    private fun show(backup: BackupState) {
        state.value = VaultUiState(route = Route.BACKUP, backup = backup)
    }

    private companion object {
        const val LEFT_OUT = "Not in it: shared vaults and files attached to items."
    }
}
