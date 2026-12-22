package gg.scala.obsidian.android.backup

import gg.scala.obsidian.android.FakeVault
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.ffi.ObsidianException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import java.io.IOException
import java.time.LocalDate
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-12-20
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SaveBackupTest {
    private val dispatcher = StandardTestDispatcher()
    private val sealed = byteArrayOf(1, 2, 3)
    private val vault = FakeVault(created = true).also { it.backup = { sealed.copyOf() } }

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun theOutcomeWaitsForTheUnlockAfterThePickerLockedTheVault() = runTest(dispatcher) {
        val model = choosing()
        model.leftForeground()
        assertNull(model.ui.value.backup)

        val document = FakeDocument()
        model.backupLocationChosen(document)
        advanceUntilIdle()
        assertContentEquals(sealed, document.written)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.backup)

        model.leftForeground()
        unlock(model)
        assertEquals(Route.BACKUP, model.ui.value.route)
        assertEquals(BackupState(BackupStep.SAVED, fileName = FILE), model.ui.value.backup)

        model.leaveBackup()
        advanceUntilIdle()
        assertEquals(Route.SETTINGS, model.ui.value.route)
        model.lock()
        unlock(model)
        assertEquals(Route.LIST, model.ui.value.route)
    }

    @Test
    fun nothingIsClaimedUntilTheWriteReturns() = runTest(dispatcher) {
        val model = choosing()
        val document = FakeDocument {
            assertEquals(BackupStep.WRITING, model.ui.value.backup?.step)
            FILE
        }
        model.backupLocationChosen(document)
        assertEquals(BackupState(BackupStep.WRITING), model.ui.value.backup)
        advanceUntilIdle()
        assertEquals(BackupStep.SAVED, model.ui.value.backup?.step)
    }

    @Test
    fun aFailedWriteIsReportedAndSavingAgainMakesAFreshBackup() = runTest(dispatcher) {
        var made = 0
        vault.backup = {
            made++
            sealed.copyOf()
        }
        val model = choosing()
        model.backupLocationChosen(FakeDocument { throw IOException() })
        advanceUntilIdle()
        assertEquals(BackupState(failure = BackupFailure.NOT_WRITTEN), model.ui.value.backup)

        model.makeBackup()
        advanceUntilIdle()
        assertEquals(2, made)
        assertEquals(BackupStep.SEALED, model.ui.value.backup?.step)
    }

    @Test
    fun cancellingThePickerReturnsToSaveAndDropsTheBackup() = runTest(dispatcher) {
        val model = choosing()
        model.leftForeground()
        model.backupLocationChosen(null)
        unlock(model)
        assertEquals(Route.BACKUP, model.ui.value.route)
        assertEquals(BackupState(), model.ui.value.backup)

        val late = FakeDocument()
        model.backupLocationChosen(late)
        advanceUntilIdle()
        assertNull(late.written)
        assertEquals(1, late.discarded)
        assertEquals(BackupState(), model.ui.value.backup)
    }

    @Test
    fun lockingOrLeavingWhileTheBackupIsMadeDropsIt() = runTest(dispatcher) {
        val interruptions = listOf(
            { model: VaultViewModel -> model.lock() },
            { model: VaultViewModel -> model.leaveBackup() },
        )
        for (interrupt in interruptions) {
            val model = opened()
            vault.backup = {
                interrupt(model)
                sealed.copyOf()
            }
            model.makeBackup()
            advanceUntilIdle()
            assertNull(model.ui.value.backup)

            val document = FakeDocument()
            model.backupLocationChosen(document)
            advanceUntilIdle()
            assertNull(document.written)
        }
    }

    @Test
    fun lockingBeforeThePickerOpensDropsTheBackup() = runTest(dispatcher) {
        val model = opened()
        model.makeBackup()
        advanceUntilIdle()
        assertEquals(BackupStep.SEALED, model.ui.value.backup?.step)
        model.lock()
        var launched = false
        model.chooseBackupLocation { launched = true }
        unlock(model)
        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(!launched)
    }

    @Test
    fun thePickerOpensOnceForEachBackup() = runTest(dispatcher) {
        val model = choosing()
        var launched = false
        model.chooseBackupLocation { launched = true }
        assertTrue(!launched)
    }

    @Test
    fun aLocationReturnedAfterARestartIsReportedAsNotSaved() = runTest(dispatcher) {
        val model = model()
        val document = FakeDocument()
        model.backupLocationChosen(document)
        model.start()
        advanceUntilIdle()
        assertNull(document.written)
        assertEquals(1, document.discarded)

        unlock(model)
        assertEquals(Route.BACKUP, model.ui.value.route)
        assertEquals(BackupState(failure = BackupFailure.NOT_WRITTEN), model.ui.value.backup)
    }

    @Test
    fun leavingDuringTheWriteKeepsTheOutcomeForLater() = runTest(dispatcher) {
        val model = choosing()
        model.backupLocationChosen(FakeDocument())
        model.leaveBackup()
        advanceUntilIdle()
        assertEquals(Route.SETTINGS, model.ui.value.route)
        model.openBackup()
        advanceUntilIdle()
        assertEquals(BackupStep.SAVED, model.ui.value.backup?.step)
    }

    @Test
    fun aVaultWithoutARecoveryKeyCannotStartABackup() = runTest(dispatcher) {
        vault.recoverable = false
        val model = opened()
        assertEquals(BackupStep.NO_KEY, model.ui.value.backup?.step)
        model.makeBackup()
        advanceUntilIdle()
        assertEquals(BackupStep.NO_KEY, model.ui.value.backup?.step)
    }

    @Test
    fun aPendingKeyIsConfirmedBeforeSavingAndNothingStartsByItself() = runTest(dispatcher) {
        val model = settings()
        vault.pending = "aaaa bbbb cccc dddd"
        model.openBackup()
        advanceUntilIdle()
        assertEquals(BackupStep.KEY_PENDING, model.ui.value.backup?.step)

        model.showBackupKit()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.BACKUP, model.ui.value.route)
        assertEquals(BackupState(), model.ui.value.backup)
    }

    @Test
    fun aRefusedBackupIsReportedWithoutGuessingTheReason() = runTest(dispatcher) {
        vault.backup = { throw ObsidianException.NotAllowed() }
        val model = opened()
        model.makeBackup()
        advanceUntilIdle()
        assertEquals(BackupState(failure = BackupFailure.NOT_MADE), model.ui.value.backup)
    }

    @Test
    fun aKeyReplacedOnAPeerBlocksRetryUntilTheDialogIsReopened() = runTest(dispatcher) {
        var attempts = 0
        vault.backup = {
            attempts++
            throw ObsidianException.RecoveryKeyUnconfirmedElsewhere()
        }
        val model = opened()
        model.makeBackup()
        advanceUntilIdle()

        assertEquals(BackupState(failure = BackupFailure.KEY_UNCONFIRMED_ELSEWHERE), model.ui.value.backup)
        model.makeBackup()
        advanceUntilIdle()
        assertEquals(1, attempts)
    }

    @Test
    fun theSuggestedNameOnlyCarriesTheDate() =
        assertEquals("obsidian-backup-2026-01-05.obsidian", backupFileName(LocalDate.of(2026, 1, 5)))

    private fun model() = VaultViewModel(
        session = vault,
        biometricsReady = { false },
        copyToClipboard = { _, _ -> },
        worker = dispatcher,
    )

    private fun TestScope.unlock(model: VaultViewModel) {
        model.unlockWithPassword()
        advanceUntilIdle()
    }

    private fun TestScope.settings(): VaultViewModel {
        val model = model()
        model.start()
        advanceUntilIdle()
        unlock(model)
        model.openSettings()
        advanceUntilIdle()
        assertEquals(Route.SETTINGS, model.ui.value.route)
        return model
    }

    private fun TestScope.opened(): VaultViewModel {
        val model = settings()
        model.openBackup()
        advanceUntilIdle()
        assertEquals(Route.BACKUP, model.ui.value.route)
        return model
    }

    private fun TestScope.choosing(): VaultViewModel {
        val model = opened()
        model.makeBackup()
        advanceUntilIdle()
        var launched = false
        model.chooseBackupLocation { launched = true }
        assertTrue(launched)
        assertEquals(BackupStep.CHOOSING, model.ui.value.backup?.step)
        return model
    }

    /**
     * @author Luna
     * @date 2026-12-20
     */
    private class FakeDocument(private val outcome: () -> String? = { FILE }) : BackupDocument {
        var written: ByteArray? = null
        var discarded = 0

        override fun write(sealed: ByteArray): String? {
            written = sealed
            return outcome()
        }

        override fun discardIfEmpty() {
            discarded++
        }
    }

    private companion object {
        const val FILE = "obsidian-backup-2026-12-20.obsidian"
    }
}
