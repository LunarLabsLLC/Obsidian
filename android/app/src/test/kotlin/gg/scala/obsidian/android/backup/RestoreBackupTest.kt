package gg.scala.obsidian.android.backup

import gg.scala.obsidian.android.FakeVault
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.RestoreItemView
import gg.scala.obsidian.ffi.RestoreOutcome
import gg.scala.obsidian.ffi.RestorePreview
import gg.scala.obsidian.ffi.RestoreSummary
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import java.io.IOException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-12-20
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RestoreBackupTest {
    private val dispatcher = StandardTestDispatcher()
    private val picked = PickedBackup("old-backup", byteArrayOf(1, 2, 3))
    private val typedKey = "A".repeat(RECOVERY_KEY_LENGTH)
    private var slept = 0L
    private val vault = FakeVault(created = true).also {
        it.restorePreview = { preview(added = 2) }
        it.restoreApply = { preview(added = 2).summary }
    }

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun aFilePickedWhileLockedWaitsWithAnEmptyKeyFieldForTheUnlock() = runTest(dispatcher) {
        val model = choosing()
        model.leftForeground()
        assertTrue(vault.locked)
        model.restoreFileChosen { picked }
        runCurrent()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.restore)
        assertTrue(model.ui.value.resuming)
        assertTrue(vault.locked)

        model.leftForeground()
        advanceTimeBy(HELD - 1)
        unlock(model)
        assertEquals(Route.RESTORE, model.ui.value.route)
        assertEquals(RestoreState(RestoreStep.KEY, file = picked), model.ui.value.restore)
        assertEquals("", model.ui.value.recoveryKey)
    }

    @Test
    fun aPickedFileIsDroppedAfterFiveMinutesAlsoWhenTheDeviceSlept() = runTest(dispatcher) {
        val waited = choosing()
        waited.leftForeground()
        waited.restoreFileChosen { picked }
        advanceTimeBy(HELD + 1)
        assertFalse(waited.ui.value.resuming)
        unlock(waited)
        assertEquals(Route.LIST, waited.ui.value.route)

        val asleep = choosing()
        asleep.leftForeground()
        asleep.restoreFileChosen { picked }
        runCurrent()
        slept = HELD
        unlock(asleep)
        assertEquals(Route.LIST, asleep.ui.value.route)
        assertNull(asleep.ui.value.restore)
    }

    @Test
    fun aSecondPickerIsNotCutShortByTheFirstFilesDeadline() = runTest(dispatcher) {
        val model = keyed()
        choose(model)
        model.leftForeground()
        advanceTimeBy(HELD + 1)
        val other = PickedBackup("other", byteArrayOf(4))
        model.restoreFileChosen { other }
        unlock(model)
        assertSame(other, model.ui.value.restore?.file)
    }

    @Test
    fun lockingDropsTheKeyTheFileAndTheReview() = runTest(dispatcher) {
        for (model in listOf(keyed(), reviewing())) {
            model.leftForeground()
            assertNull(model.ui.value.restore)
            assertEquals("", model.ui.value.recoveryKey)
            assertFalse(model.ui.value.resuming)
            unlock(model)
            assertEquals(Route.LIST, model.ui.value.route)
            model.addRestored()
            model.openRestoreFile()
            runCurrent()
        }
        assertEquals(listOf("preview"), vault.restoreCalls)
    }

    @Test
    fun anAnswerThatArrivesAfterALockOrAfterLeavingIsReleased() = runTest(dispatcher) {
        val interruptions = listOf(
            Route.UNLOCK to { model: VaultViewModel -> model.lock() },
            Route.SETTINGS to { model: VaultViewModel -> model.leaveRestore() },
        )
        for ((route, interrupt) in interruptions) {
            val model = keyed()
            vault.restoreCalls.clear()
            vault.restorePreview = {
                interrupt(model)
                preview(added = 2)
            }
            model.openRestoreFile()
            runCurrent()
            assertEquals(route, model.ui.value.route)
            assertNull(model.ui.value.restore)
            assertEquals("", model.ui.value.recoveryKey)
            assertEquals("cancel", vault.restoreCalls.last())
        }
    }

    @Test
    fun aReadThatFinishesAfterLeavingIsIgnored() = runTest(dispatcher) {
        val model = choosing()
        model.restoreFileChosen {
            model.leaveRestore()
            picked
        }
        runCurrent()
        assertEquals(Route.SETTINGS, model.ui.value.route)
        model.openRestore()
        assertEquals(RestoreState(), model.ui.value.restore)
    }

    @Test
    fun cancellingThePickerKeepsThePriorScreenWithoutTheKey() = runTest(dispatcher) {
        val first = choosing()
        first.restoreFileChosen(null)
        assertEquals(RestoreState(), first.ui.value.restore)

        val model = keyed()
        choose(model)
        assertEquals("", model.ui.value.recoveryKey)
        model.restoreFileChosen(null)
        assertEquals(RestoreState(RestoreStep.KEY, file = picked), model.ui.value.restore)
    }

    @Test
    fun anUnreadableFileIsReportedAfterTheUnlock() = runTest(dispatcher) {
        val model = choosing()
        model.leftForeground()
        model.restoreFileChosen { throw IOException() }
        runCurrent()
        unlock(model)
        assertEquals(RestoreState(failure = RestoreFailure.UNREADABLE), model.ui.value.restore)
    }

    @Test
    fun aFileReturnedAfterARestartStartsAgainAtChoosing() = runTest(dispatcher) {
        val model = model()
        model.restoreFileChosen { error("a file from before the restart was read") }
        model.start()
        runCurrent()
        assertTrue(model.ui.value.resuming)
        unlock(model)
        assertEquals(Route.RESTORE, model.ui.value.route)
        assertEquals(RestoreState(), model.ui.value.restore)
    }

    @Test
    fun aRefusedKeyStaysForCorrectionAndIsZeroedInTheCall() = runTest(dispatcher) {
        val model = keyed()
        vault.restorePreview = { throw ObsidianException.BackupUnopened() }
        model.openRestoreFile()
        runCurrent()
        assertEquals(RestoreState(RestoreStep.KEY, file = picked), model.ui.value.restore)
        assertEquals(Field.RECOVERY_KEY, model.ui.value.errorField)
        assertEquals(typedKey, model.ui.value.recoveryKey)
        assertTrue(vault.handed.last().all { it == 0.toByte() })

        model.recoveryKey(typedKey.dropLast(1))
        assertNull(model.ui.value.error)
        model.openRestoreFile()
        runCurrent()
        assertEquals(listOf("preview"), vault.restoreCalls)
    }

    @Test
    fun theReviewHoldsCountsAndNothingIsAddedUntilAddIsPressedOnce() = runTest(dispatcher) {
        val model = model()
        model.start()
        runCurrent()
        unlock(model)
        val selected = vault.catalog.first().id
        model.selectVault(selected)
        model.search("old search")
        runCurrent()
        assertEquals(selected, model.ui.value.selectedVaultId)
        assertEquals("old search", model.ui.value.query)
        model.openSettings()
        runCurrent()
        model.openRestore()
        choose(model)
        model.restoreFileChosen { picked }
        runCurrent()
        model.recoveryKey(typedKey)
        model.openRestoreFile()
        runCurrent()
        val review = model.ui.value.restore?.review
        assertEquals("", model.ui.value.recoveryKey)
        assertNull(model.ui.value.restore?.file)
        assertEquals(listOf(RestorePlace("Work", 1, 1), RestorePlace("Work", 1, 0)), review?.counts?.places)
        assertFalse(model.ui.value.restore.toString().contains(TITLE))
        assertEquals(listOf("preview"), vault.restoreCalls)

        vault.catalog = vault.catalog + VaultView("restored", "Restored", false)
        model.addRestored()
        model.addRestored()
        model.leaveRestore()
        runCurrent()
        assertEquals(RestoreState(RestoreStep.DONE, added = review?.counts), model.ui.value.restore)
        model.addRestored()
        runCurrent()
        assertEquals(listOf("preview", "apply ticket-1"), vault.restoreCalls)

        model.finishRestore()
        runCurrent()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("", model.ui.value.query)
        assertNull(model.ui.value.selectedVaultId)
        assertEquals(vault.catalog, model.ui.value.vaults)
        assertNull(vault.queries.last())
    }

    @Test
    fun aBackupThatAddsNothingCannotBeAdded() = runTest(dispatcher) {
        vault.restorePreview = { preview(added = 0) }
        val model = reviewing()
        assertEquals(true, model.ui.value.restore?.review?.counts?.addsNothing)
        model.addRestored()
        runCurrent()
        assertEquals(listOf("preview"), vault.restoreCalls)
    }

    @Test
    fun aChangedVaultIsRecountedAndNeedsAddAgain() = runTest(dispatcher) {
        val model = reviewing()
        vault.restoreApply = { throw ObsidianException.RestoreOutdated() }
        vault.restoreRecount = { preview(added = 1) }
        model.addRestored()
        runCurrent()
        val shown = model.ui.value.restore
        assertEquals(RestoreStep.REVIEW, shown?.step)
        assertEquals(1, shown?.recounts)
        assertEquals(1, shown?.review?.counts?.added)
        assertEquals(listOf("preview", "apply ticket-1", "recount ticket-1"), vault.restoreCalls)

        vault.restoreApply = { preview(added = 1).summary }
        model.addRestored()
        runCurrent()
        assertEquals(RestoreStep.DONE, model.ui.value.restore?.step)
    }

    @Test
    fun aFailedAddReleasesTheBackupAndIsNotRepeated() = runTest(dispatcher) {
        val model = reviewing()
        vault.restoreApply = { throw ObsidianException.Storage() }
        model.addRestored()
        runCurrent()
        assertEquals(RestoreState(failure = RestoreFailure.NOT_ADDED), model.ui.value.restore)
        model.addRestored()
        runCurrent()
        assertEquals(listOf("preview", "apply ticket-1", "cancel"), vault.restoreCalls)
    }

    @Test
    fun aLockWhileAddingClaimsNothingAndNeverAddsAgainByItself() = runTest(dispatcher) {
        val model = reviewing()
        vault.restoreApply = {
            model.lock()
            preview(added = 2).summary
        }
        model.addRestored()
        runCurrent()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.restore)

        advanceTimeBy(HELD + 1)
        unlock(model)
        assertEquals(RestoreState(failure = RestoreFailure.INTERRUPTED), model.ui.value.restore)
        assertEquals(1, vault.restoreCalls.count { it == "apply ticket-1" })
    }

    @Test
    fun aLinkedVaultIsNotOfferedRestoreAndIsRefusedIfItWasLinkedSince() = runTest(dispatcher) {
        vault.syncServerUrl = SERVER
        val linked = settings()
        assertEquals(false, linked.ui.value.restoreOffered)
        linked.openRestore()
        assertEquals(Route.SETTINGS, linked.ui.value.route)

        vault.syncServerUrl = null
        val opening = keyed()
        vault.syncServerUrl = SERVER
        opening.openRestoreFile()
        runCurrent()
        assertEquals(RestoreFailure.LINKED, opening.ui.value.restore?.failure)
        assertTrue(vault.restoreCalls.isEmpty())

        vault.syncServerUrl = null
        val adding = reviewing()
        vault.syncServerUrl = SERVER
        adding.addRestored()
        runCurrent()
        assertEquals(RestoreState(failure = RestoreFailure.LINKED), adding.ui.value.restore)
        assertEquals(listOf("preview", "cancel"), vault.restoreCalls)
    }

    @Test
    fun theWordingFollowsTheCounts() {
        assertEquals("2 items", preview(added = 2).summary.counts().headline)
        assertEquals(
            "1 new vault · 1 of the 2 items goes to Trash",
            preview(added = 2).summary.counts().copy(vaults = 1, trashed = 1).details,
        )
        assertEquals("2 vaults and 1 folder", RestoreCounts(vaults = 2, folders = 1).headline)
        assertEquals("The item goes to Trash", RestoreCounts(added = 1, trashed = 1).details)
        assertTrue(RestoreCounts(duplicates = 4).addsNothing)
    }

    private fun preview(added: Int): RestorePreview {
        val items = List(added) { item("vault-$it", RestoreOutcome.ADDED) } +
            item("vault-0", RestoreOutcome.ALREADY_HERE)
        return RestorePreview(
            ticket = "ticket-1",
            createdUnixSeconds = 1_765_000_000uL,
            addsVaultsToServer = false,
            summary = RestoreSummary(
                vaultsCreated = 0u,
                foldersCreated = 0u,
                added = added.toUInt(),
                addedInTrash = 0u,
                duplicates = 1u,
                items = items,
            ),
        )
    }

    private fun item(vaultId: String, outcome: RestoreOutcome) = RestoreItemView(
        vaultId = vaultId,
        vaultName = "Work",
        folderName = null,
        title = TITLE,
        outcome = outcome,
        matches = emptyList(),
    )

    private fun TestScope.model() = VaultViewModel(
        session = vault,
        biometricsReady = { false },
        copyToClipboard = { _, _ -> },
        worker = dispatcher,
        elapsedMillis = { currentTime + slept },
    )

    private fun TestScope.unlock(model: VaultViewModel) {
        model.unlockWithPassword()
        runCurrent()
    }

    private fun TestScope.settings(): VaultViewModel {
        val model = model()
        model.start()
        runCurrent()
        unlock(model)
        model.openSettings()
        runCurrent()
        return model
    }

    private fun TestScope.choosing(): VaultViewModel {
        val model = settings()
        model.openRestore()
        assertEquals(Route.RESTORE, model.ui.value.route)
        choose(model)
        return model
    }

    private fun choose(model: VaultViewModel) {
        var launches = 0
        model.chooseRestoreFile { launches++ }
        model.chooseRestoreFile { launches++ }
        assertEquals(1, launches)
        assertEquals(RestoreStep.CHOOSING, model.ui.value.restore?.step)
    }

    private fun TestScope.keyed(): VaultViewModel {
        val model = choosing()
        model.restoreFileChosen { picked }
        runCurrent()
        assertEquals(RestoreStep.KEY, model.ui.value.restore?.step)
        model.recoveryKey(typedKey)
        return model
    }

    private fun TestScope.reviewing(): VaultViewModel {
        val model = keyed()
        model.openRestoreFile()
        runCurrent()
        assertEquals(RestoreStep.REVIEW, model.ui.value.restore?.step)
        return model
    }

    private companion object {
        const val HELD = 300_000L
        const val TITLE = "synthetic title"
        const val SERVER = "https://vault.example.com"
    }
}
