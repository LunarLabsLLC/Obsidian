package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.PickedBackup
import gg.scala.obsidian.android.backup.RestoreCounts
import gg.scala.obsidian.android.backup.RestoreFailure
import gg.scala.obsidian.android.backup.RestorePlace
import gg.scala.obsidian.android.backup.RestoreReview
import gg.scala.obsidian.android.backup.RestoreState
import gg.scala.obsidian.android.backup.RestoreStep
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH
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
class RestoreBackupScreenTest {
    @get:Rule
    val compose = createComposeRule()

    private val settings = VaultUiState(route = Route.SETTINGS, restoreOffered = true)
    private val state = mutableStateOf(settings)
    private val calls = mutableListOf<String>()
    private val file = PickedBackup("old-backup", byteArrayOf(1))
    private val counts = RestoreCounts(
        vaults = 1,
        added = 42,
        trashed = 2,
        duplicates = 7,
        places = listOf(RestorePlace("Personal", 30, 7), RestorePlace("Work", 12, 0)),
    )

    @Test
    fun aLinkedVaultSeesWhyOpeningIsUnavailable() {
        state.value = settings.copy(restoreOffered = false)
        showApp()
        compose.onNodeWithText("Opening a backup isn’t available yet while this vault syncs with a server.")
            .performScrollTo()
            .assertIsNotEnabled()
    }

    @Test
    fun theFocusFollowsTheFileTheKeyTheReviewTheResultAndTheWayBack() {
        showApp()
        compose.onNodeWithText("Open an encrypted backup").performScrollTo().performClick()
        compose.onNodeWithText("Open an encrypted backup").assertIsFocused()
        compose.onNodeWithText(LEFT_OUT).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Choose a file").performScrollTo().performClick()

        show(RestoreState(RestoreStep.KEY, file = file))
        compose.onNode(hasSetTextAction()).assertIsFocused()
        compose.onNodeWithText("old-backup").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Open backup").performScrollTo().assertIsNotEnabled()
        show(RestoreState(RestoreStep.KEY, file = file), recoveryKey = "A".repeat(RECOVERY_KEY_LENGTH))
        compose.onNodeWithText("Open backup").performScrollTo().assertIsEnabled().performClick()

        show(review())
        compose.onNodeWithText("Review the backup").assertIsFocused()
        compose.onNodeWithText("30 to add · 7 already here").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("42 to add · 7 already here").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("1 new vault · 2 of the 42 items go to Trash").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(LEFT_OUT).performScrollTo().assertIsDisplayed()

        show(review().copy(recounts = 1))
        compose.onNodeWithText("Your vault changed. Review the new numbers.").assertIsFocused()
        compose.onNodeWithText("Add 42 items").performScrollTo().performClick()

        show(review().copy(step = RestoreStep.ADDING))
        compose.onNodeWithText("Adding items…").performScrollTo().assertIsNotEnabled()
        compose.onNodeWithText("Cancel").assertDoesNotExist()
        compose.onNodeWithText("Settings").assertDoesNotExist()

        show(RestoreState(RestoreStep.DONE, added = counts))
        compose.onNodeWithText("42 items added").assertIsFocused()
        compose.onNodeWithText("Shares, organizations and emergency access of the old account did not come back.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("7 items were already here.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Done").performScrollTo().performClick()
        compose.runOnIdle { assertEquals(listOf("choose", "open", "add", "finish"), calls) }

        show(RestoreState())
        compose.onNodeWithText("Cancel").performScrollTo().performClick()
        compose.onNodeWithText("Open an encrypted backup").assertIsFocused()
    }

    @Test
    fun refusalsAndEmptyBackupsSayWhatHappened() {
        show(RestoreState(RestoreStep.KEY, file = file))
        showApp()
        compose.runOnIdle { state.value = state.value.copy(error = REFUSED, errorField = Field.RECOVERY_KEY) }
        compose.onNodeWithText(REFUSED).performScrollTo().assertIsDisplayed()

        show(RestoreState(failure = RestoreFailure.INTERRUPTED))
        compose.onNodeWithText(RestoreFailure.INTERRUPTED.message).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Choose a file").performScrollTo().assertIsEnabled()

        show(review(RestoreCounts(duplicates = 49)))
        compose.onNodeWithText("Nothing new in this backup").assertIsDisplayed()
        compose.onNodeWithText("All 49 items are already here.").assertIsDisplayed()
        compose.onNodeWithText("Cancel").assertDoesNotExist()
        compose.onNodeWithText("Done").performScrollTo().assertIsEnabled()

        show(review(RestoreCounts()))
        compose.onNodeWithText("This backup is empty").assertIsDisplayed()
    }

    private fun showApp() {
        val actions = inertActions(
            openRestore = { show(RestoreState()) },
            leaveRestore = { state.value = settings },
            chooseRestoreFile = { calls += "choose" },
            openRestoreFile = { calls += "open" },
            addRestored = { calls += "add" },
            finishRestore = { calls += "finish" },
        )
        compose.setContent {
            ObsidianTheme { ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC) }
        }
    }

    private fun review(shown: RestoreCounts = counts) = RestoreState(
        step = RestoreStep.REVIEW,
        review = RestoreReview("ticket", "old-backup", 1_765_000_000uL, shown),
    )

    private fun show(restore: RestoreState, recoveryKey: String = "") {
        state.value = VaultUiState(route = Route.RESTORE, restore = restore, recoveryKey = recoveryKey)
    }

    private companion object {
        const val LEFT_OUT = "Not in it: shared vaults and files attached to items."
        const val REFUSED = "This Recovery Key does not open the backup, or the file was changed."
    }
}
