package gg.scala.obsidian.android.devices

import gg.scala.obsidian.android.FakeVault
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.backup.BackupDocument
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.ffi.DeviceJoin
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.SignInReplaced
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import java.io.IOException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-12-28
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DevicesTest {
    private val dispatcher = StandardTestDispatcher()
    private val phone = device("c41e90a7", 3u, "Sample phone", "2026-12-27", thisDevice = true)
    private val laptop = device("7b02d3f8", 1u, "Sample laptop", "2026-12-14")
    private val unnamed = device("90d4b7e2", 0u, null, null, joinedBy = DeviceJoin.RECOVERY)

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun onlyALinkedVaultWithoutASecretKeyOffersDevices() = runTest(dispatcher) {
        for ((linked, secretKey, offered) in listOf(
            Triple(true, false, true),
            Triple(true, true, false),
            Triple(false, false, false),
        )) {
            val vault = vault().apply {
                syncRegistered = linked
                syncServerUrl = SERVER.takeIf { linked }
                hasSecretKey = secretKey
            }
            val model = unlocked(vault)
            model.openSettings()
            advanceUntilIdle()
            assertEquals(offered, model.ui.value.devicesOffered)
            model.openDevices()
            advanceUntilIdle()
            assertEquals(if (offered) Route.DEVICES else Route.SETTINGS, model.ui.value.route)
        }
    }

    @Test
    fun activeEntriesAreListedNewestFirstAndOnlyUnclearOnesShowAnId() = runTest(dispatcher) {
        val removed = device("0a0a0a0a", 2u, "Old phone", "2026-12-15").copy(removedAtEntry = 4u)
        val shown = opened(vault(unnamed, laptop, removed, phone)).ui.value.devices!!
        assertEquals(listOf(phone, laptop, unnamed), shown.active)
        assertEquals(listOf("This device", "Added Dec 27, 2026", "ID c41e 90a7"), shown.details(phone))
        assertEquals(listOf("Added Dec 14, 2026"), shown.details(laptop))
        assertEquals("Unnamed device", unnamed.shownName)
        assertEquals(listOf("ID 90d4 b7e2", "Added by Recovery Key"), shown.details(unnamed))

        val named = shown.copy(devices = listOf(laptop, phone))
        assertFalse(named.namesUnclear)
        assertEquals(listOf("This device", "Added Dec 27, 2026"), named.details(phone))
        val twin = laptop.copy(deviceId = "2e956a1c", addedOn = "2026-12-02")
        val twins = shown.copy(devices = listOf(laptop, twin, phone))
        assertEquals(listOf("Added Dec 2, 2026", "ID 2e95 6a1c"), twins.details(twin))
        assertEquals(listOf("Added Dec 14, 2026", "ID 7b02 d3f8"), twins.details(laptop))
    }

    @Test
    fun aRemovalShowsTheKitAndEndsOnlyAfterACheckedConfirmation() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, laptop)
        assertEquals(listOf(laptop.deviceId to PASSWORD), vault.removals)
        val kit = model.ui.value.devices!!
        assertEquals(DevicesStep.KIT, kit.step)
        assertEquals("", kit.back()?.recoveryKey)
        assertEquals(laptop.deviceId, kit.target?.deviceId)
        assertEquals(vault.newKey, kit.recoveryKey)
        assertEquals("", model.ui.value.password)
        assertTrue(kit.kitPending)

        model.checkKit()
        model.lastFour("dddc")
        model.password(PASSWORD)
        model.confirmKit()
        advanceUntilIdle()
        assertEquals(Field.LAST_FOUR, model.ui.value.errorField)
        assertTrue(vault.keyChecks.isEmpty())

        model.lastFour("dddd")
        assertNull(model.ui.value.error)
        model.confirmKit()
        advanceUntilIdle()
        val settled = model.ui.value.devices!!
        assertEquals(listOf(vault.newKey), vault.keyChecks)
        assertEquals("", vault.pending)
        assertEquals(DevicesStep.LIST, settled.step)
        assertEquals(listOf(phone, unnamed), settled.active)
        assertEquals(Triple("", "", null), Triple(settled.recoveryKey, settled.lastFour, settled.target))
        assertFalse(settled.kitPending)
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })
    }

    @Test
    fun aKeyReplacedWhileTheKitWasOpenIsNotConfirmed() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, laptop)
        model.checkKit()
        model.lastFour("dddd")
        model.password(PASSWORD)
        vault.pending = "aaaa bbbb cccc eeee"
        model.confirmKit()
        advanceUntilIdle()
        assertEquals("aaaa bbbb cccc eeee", vault.pending)
        assertEquals(DevicesStep.KIT to vault.pending, model.ui.value.devices!!.run { step to recoveryKey })

        model.checkKit()
        model.lastFour("eeee")
        model.password(PASSWORD)
        vault.failCheckWith = ObsidianException.RecoveryKeyReplacedElsewhere()
        model.confirmKit()
        advanceUntilIdle()
        assertEquals(DevicesStep.KEY_REPLACED, model.ui.value.devices?.step)
        assertEquals("", model.ui.value.devices?.recoveryKey)
    }

    @Test
    fun aRefusedRemovalSaysWhyAndKeepsTheDevice() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        val refusals = listOf(
            ObsidianException.WrongCredential() to "That master password did not match. Try again.",
            ObsidianException.SyncTransport() to NO_CONNECTION,
            ObsidianException.SyncHttp(503.toUShort()) to NO_CONNECTION,
            ObsidianException.SyncHttp(403.toUShort()) to "The sync server returned HTTP 403.",
            ObsidianException.DeviceKey(DeviceKeyException.Cancelled()) to
                "Confirm with your fingerprint, face or screen lock.",
        )
        model.askToRemoveDevice(laptop)
        for ((refusal, message) in refusals) {
            vault.failKeyChangeWith = refusal
            model.password(PASSWORD)
            model.removeDevice()
            advanceUntilIdle()
            val shown = model.ui.value
            assertEquals(DevicesStep.REMOVE, shown.devices?.step)
            assertEquals(message, shown.error)
            assertEquals(Field.PASSWORD.takeIf { refusal is ObsidianException.WrongCredential }, shown.errorField)
            assertEquals(PASSWORD, shown.password)
            assertFalse(shown.busy)
        }
        assertTrue(vault.registry.all { it.removedAtEntry == null })
        model.leaveDevices()
        assertEquals(Triple("", null, DevicesStep.LIST), model.ui.value.run { Triple(password, error, devices?.step) })
    }

    @Test
    fun anUnfinishedRemovalIsMarkedAndCanBeRepeated() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, unnamed)
        vault.failKeyChangeWith = ObsidianException.SyncTransport()
        model.leaveDevices()
        remove(model, laptop)
        model.leaveDevices()
        assertEquals(laptop.deviceId, model.ui.value.devices?.unfinished)

        for (kitWaits in listOf(true, false)) {
            if (!kitWaits) vault.pending = ""
            model.leftForeground()
            unlock(model)
            assertEquals(Route.DEVICES, model.ui.value.route)
            assertEquals(
                Triple(DevicesStep.LIST, laptop.deviceId, kitWaits),
                model.ui.value.devices?.run { Triple(step, unfinished, kitPending) },
            )
        }
        model.showNewKit()
        assertEquals(DevicesStep.REMOVE to laptop, model.ui.value.devices?.run { step to target })
        assertTrue(vault.keyChecks.isEmpty())

        vault.failKeyChangeWith = null
        model.password(PASSWORD)
        model.removeDevice()
        advanceUntilIdle()
        assertEquals(DevicesStep.KIT, model.ui.value.devices?.step)
        assertNull(model.ui.value.devices?.unfinished)
    }

    @Test
    fun aRecoveryKeyUnlockThatCannotSyncStillOpensTheVault() = runTest(dispatcher) {
        val vault = vault().apply { keyChangeUnfinished = true }
        val model = VaultViewModel(vault, { false }, { _, _ -> }, worker = dispatcher)
        model.useRecoveryKey()
        model.recoveryKey(vault.newKey)
        model.unlockWithRecoveryKey()
        advanceUntilIdle()
        model.skipNewPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST to null, model.ui.value.run { route to error })
    }

    @Test
    fun aKeyThatWasNotCheckedIsNeverShownOnALinkedPhone() = runTest(dispatcher) {
        val vault = vault().apply { pending = newKey }
        val byRecoveryKey = VaultViewModel(vault, { false }, { _, _ -> }, worker = dispatcher)
        byRecoveryKey.useRecoveryKey()
        byRecoveryKey.recoveryKey(vault.newKey)
        byRecoveryKey.unlockWithRecoveryKey()
        advanceUntilIdle()
        byRecoveryKey.skipNewPassword()
        advanceUntilIdle()
        vault.deviceMissing = true
        for (model in listOf(byRecoveryKey, unlocked(vault))) {
            assertEquals(Route.LIST to "", model.ui.value.run { route to recoveryKey })
            model.openSettings()
            advanceUntilIdle()
            model.openBackup()
            advanceUntilIdle()
            assertEquals(BackupStep.KEY_UNCHECKED, model.ui.value.backup?.step)
            model.showBackupKit()
            advanceUntilIdle()
            assertEquals(Route.BACKUP to "", model.ui.value.run { route to recoveryKey })
        }
    }

    @Test
    fun theBackupLeadsToAnUnfinishedRemovalInsteadOfTheKeptKit() = runTest(dispatcher) {
        val vault = vault().apply {
            pending = newKey
            unfinished = laptop.deviceId
        }
        val model = unlocked(vault)
        model.leaveDevices()
        advanceUntilIdle()
        model.openBackup()
        advanceUntilIdle()
        model.showBackupKit()
        advanceUntilIdle()
        assertEquals(Route.DEVICES, model.ui.value.route)
        assertEquals(
            Triple(DevicesStep.LIST, laptop.deviceId, ""),
            model.ui.value.devices?.run { Triple(step, unfinished, recoveryKey) },
        )
        assertTrue(vault.keyChecks.isEmpty())
    }

    @Test
    fun leavingTheBackupStopsItFromLeadingToTheDevices() = runTest(dispatcher) {
        val vault = vault().apply {
            pending = newKey
            unfinished = laptop.deviceId
        }
        val model = unlocked(vault)
        model.leaveDevices()
        advanceUntilIdle()
        model.openBackup()
        advanceUntilIdle()
        assertEquals(BackupStep.KEY_PENDING, model.ui.value.backup?.step)
        model.showBackupKit()
        model.leaveBackup()
        advanceUntilIdle()
        assertEquals(Route.SETTINGS to null, model.ui.value.run { route to devices })
    }

    @Test
    fun aPrintedStateLeavesOutTheRecoveryKey() {
        val printed = DevicesState(recoveryKey = "marker", lastFour = "marker").toString()
        assertFalse(printed.contains("marker"))
    }

    @Test
    fun aDeviceThatIsNotFoundAgainIsReportedOnce() = runTest(dispatcher) {
        for (refusal in listOf(ObsidianException.NotFound(), ObsidianException.DeviceAlreadyRemoved())) {
            val vault = vault().apply {
                failKeyChangeWith = refusal
                failCheckWith = refusal
            }
            val model = opened(vault)
            remove(model, laptop)
            assertEquals(1, vault.keyChecks.size)
            assertEquals(DevicesStep.REMOVE, model.ui.value.devices?.step)
            assertEquals(NO_CONNECTION, model.ui.value.error)
        }
    }

    @Test
    fun aPasswordChangedElsewhereNeverClaimsTheWrongRemoval() = runTest(dispatcher) {
        val vault = vault().apply { failKeyChangeWith = ObsidianException.RecoveryKeyReplacedElsewhere() }
        val model = opened(vault)
        remove(model, laptop)
        vault.registry = vault.registry.map { if (it == laptop) it.copy(removedAtEntry = 4u) else it }
        vault.failKeyChangeWith = ObsidianException.PasswordOutdated()
        model.password(PASSWORD)
        model.replaceRecoveryKey()
        advanceUntilIdle()
        assertEquals(DevicesStep.REMOVED_WITH_OLD_PASSWORD, model.ui.value.devices?.step)

        for (refusal in listOf(ObsidianException.PasswordOutdated(), ObsidianException.PasswordChangedElsewhere())) {
            val replaced = vault().apply { keyChangeUnfinished = true }
            val shown = opened(replaced)
            shown.showNewKit()
            advanceUntilIdle()
            replaced.failKeyChangeWith = refusal
            shown.password(PASSWORD)
            shown.replaceRecoveryKey()
            advanceUntilIdle()
            assertEquals(DevicesStep.KEY_REPLACED, shown.ui.value.devices?.step)
            assertEquals("Obsidian could not finish that. Try again.", shown.ui.value.error)
        }
    }

    @Test
    fun aRepeatedRemovalReportsWhatHappenedElsewhere() = runTest(dispatcher) {
        val replaced = ObsidianException.RecoveryKeyReplacedElsewhere()
        val cases = listOf(
            Triple(ObsidianException.NotFound(), null, DevicesStep.ALREADY_REMOVED),
            Triple(ObsidianException.DeviceAlreadyRemoved(), replaced, DevicesStep.KEY_REPLACED),
            Triple(replaced, null, DevicesStep.KEY_REPLACED),
            Triple(ObsidianException.PasswordOutdated(), null, DevicesStep.NOT_REMOVED),
            Triple(ObsidianException.PasswordChangedElsewhere(), null, DevicesStep.REMOVED_WITH_OLD_PASSWORD),
        )
        for ((refusal, check, step) in cases) {
            val vault = vault().apply {
                failKeyChangeWith = refusal
                failCheckWith = check
            }
            val model = opened(vault)
            remove(model, laptop)
            assertEquals(step to laptop, model.ui.value.devices?.run { this.step to target })
            assertNull(model.ui.value.error)
            assertEquals("", model.ui.value.password)
        }

        val vault = vault().apply {
            failKeyChangeWith = ObsidianException.NotFound()
            pending = newKey
        }
        val model = opened(vault)
        remove(model, laptop)
        assertEquals(DevicesStep.KIT to vault.newKey, model.ui.value.devices?.run { step to recoveryKey })
    }

    @Test
    fun aReplacedKeyIsReplacedAgainOrKept() = runTest(dispatcher) {
        val vault = vault().apply { failKeyChangeWith = ObsidianException.RecoveryKeyReplacedElsewhere() }
        val model = opened(vault)
        remove(model, laptop)
        model.leaveDevices()
        assertEquals(DevicesStep.LIST to false, model.ui.value.devices?.run { step to keyReplaced })

        remove(model, laptop)
        vault.failKeyChangeWith = null
        model.password(PASSWORD)
        model.replaceRecoveryKey()
        advanceUntilIdle()
        assertEquals(DevicesStep.KIT to laptop, model.ui.value.devices?.run { step to target })
    }

    @Test
    fun aNewKeyThatWasCutOffIsOfferedAgainAfterTheUnlock() = runTest(dispatcher) {
        val vault = vault().apply { failKeyChangeWith = ObsidianException.RecoveryKeyReplacedElsewhere() }
        val model = opened(vault)
        remove(model, laptop)
        vault.failKeyChangeWith = ObsidianException.SyncTransport()
        model.password(PASSWORD)
        model.replaceRecoveryKey()
        advanceUntilIdle()
        assertEquals(NO_CONNECTION, model.ui.value.error)
        model.leaveDevices()
        assertEquals(true, model.ui.value.devices?.kitPending)

        model.leftForeground()
        unlock(model)
        assertEquals(Route.DEVICES, model.ui.value.route)
        assertEquals(DevicesStep.LIST to true, model.ui.value.devices?.run { step to kitPending })
        model.showNewKit()
        advanceUntilIdle()
        assertEquals(DevicesStep.KEY_REPLACED to null, model.ui.value.devices?.run { step to target })
        assertNull(model.ui.value.error)

        vault.failKeyChangeWith = null
        model.password(PASSWORD)
        model.replaceRecoveryKey()
        advanceUntilIdle()
        assertEquals(DevicesStep.KIT to vault.newKey, model.ui.value.devices?.run { step to recoveryKey })
    }

    @Test
    fun aSignInWarningStaysUntilItIsEnded() = runTest(dispatcher) {
        val warning = SignInReplaced(listOf(laptop.deviceId), emptyList())
        val vault = vault().apply {
            replacedSignIn = warning
            failCheckWith = ObsidianException.RecoveryKeyReplacedElsewhere()
        }
        val model = opened(vault)
        assertEquals(true, model.ui.value.devices?.keyReplaced)
        vault.failCheckWith = null
        remove(model, laptop)
        assertEquals(warning, model.ui.value.devices?.signInReplaced)
        model.leaveDevices()
        assertEquals(false, model.ui.value.devices?.keyReplaced)
        model.endDevicesWarning()
        advanceUntilIdle()
        assertNull(vault.replacedSignIn)
        assertEquals(DevicesStep.LIST to null, model.ui.value.devices?.run { step to signInReplaced })

        vault.replacedSignIn = SignInReplaced(emptyList(), listOf(laptop.deviceId))
        vault.failCheckWith = ObsidianException.RecoveryKeyReplacedElsewhere()
        model.leaveDevices()
        advanceUntilIdle()
        model.openDevices()
        advanceUntilIdle()
        model.endDevicesWarning()
        advanceUntilIdle()
        assertEquals(DevicesStep.KEY_REPLACED to null, model.ui.value.devices?.run { step to target })
    }

    @Test
    fun aLockAtEveryStepDropsWhatWasShown() = runTest(dispatcher) {
        val steps: List<suspend (VaultViewModel) -> Unit> = listOf(
            {},
            {
                it.askToRemoveDevice(laptop)
                it.password(PASSWORD)
            },
            { remove(it, laptop) },
            {
                remove(it, laptop)
                it.checkKit()
                it.lastFour("dddd")
                it.password(PASSWORD)
            },
        )
        for (step in steps) {
            val model = opened(vault())
            step(model)
            model.leftForeground()
            advanceUntilIdle()
            assertEquals(Triple(Route.UNLOCK, null, ""), model.ui.value.run { Triple(route, devices, password) })
        }
    }

    @Test
    fun aLockDuringTheRemovalLeadsBackToItAndALockedKitIsSavedAfterTheUnlock() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        vault.during = { model.leftForeground() }
        remove(model, laptop)
        assertEquals(Route.UNLOCK to null, model.ui.value.run { route to devices })

        unlock(model)
        assertEquals(Route.DEVICES, model.ui.value.route)
        assertEquals(laptop.deviceId to false, model.ui.value.devices?.run { unfinished to kitPending })
        remove(model, laptop)
        assertEquals(DevicesStep.KIT, model.ui.value.devices?.step)

        model.leftForeground()
        unlock(model)
        assertEquals(Route.DEVICES, model.ui.value.route)
        assertEquals(DevicesStep.LIST to true, model.ui.value.devices?.run { step to kitPending })
        assertEquals("", model.ui.value.recoveryKey)

        vault.failCheckWith = ObsidianException.SyncTransport()
        model.showNewKit()
        advanceUntilIdle()
        assertEquals(NO_CONNECTION, model.ui.value.error)
        assertEquals(DevicesStep.LIST, model.ui.value.devices?.step)
        vault.failCheckWith = null
        model.showNewKit()
        advanceUntilIdle()
        assertEquals(DevicesStep.KIT to vault.newKey, model.ui.value.devices?.run { step to recoveryKey })
        assertNull(model.ui.value.devices?.target)
    }

    @Test
    fun theKitIsWrittenAfterTheUnlockThatFollowsThePicker() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, laptop)
        var asked = 0
        model.chooseKitLocation { asked++ }
        assertEquals(1, asked)
        model.leftForeground()
        val document = FakeDocument()
        model.kitLocationChosen(document)
        advanceUntilIdle()
        assertNull(document.text)

        unlock(model)
        assertEquals(DevicesStep.CHECK_KIT, model.ui.value.devices?.step)
        assertEquals(
            "Obsidian recovery kit\n\nAccount ID     ${vault.syncAccountId}\nServer         $SERVER\n" +
                "Recovery Key   ${vault.newKey}\n\nThe Recovery Key alone opens this vault.\n",
            document.text,
        )
        assertContentEquals(ByteArray(document.handed.size), document.handed)
        assertEquals(vault.newKey, vault.pending)
    }

    @Test
    fun aKitThatCannotBeWrittenIsShownAgain() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, laptop)
        model.kitLocationChosen(null)
        advanceUntilIdle()
        assertEquals(DevicesStep.KIT, model.ui.value.devices?.step)
        model.kitLocationChosen(FakeDocument { throw IOException() })
        advanceUntilIdle()
        assertEquals("Couldn’t save the file here.", model.ui.value.error)
        assertEquals(DevicesStep.KIT, model.ui.value.devices?.step)

        val document = FakeDocument()
        vault.failCheckWith = ObsidianException.SyncTransport()
        model.leftForeground()
        model.kitLocationChosen(document)
        unlock(model)
        assertTrue(document.discarded)
        assertNull(document.text)
        assertEquals(NO_CONNECTION, model.ui.value.error)
        assertEquals(DevicesStep.LIST, model.ui.value.devices?.step)
    }

    @Test
    fun aKitThatIsNoLongerPendingLeavesNoFile() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        remove(model, laptop)
        model.leftForeground()
        val document = FakeDocument()
        model.kitLocationChosen(document)
        vault.pending = ""
        unlock(model)
        assertTrue(document.discarded)
        assertNull(document.text)
        assertEquals(Route.LIST, model.ui.value.route)
    }

    @Test
    fun closingTheAppLeavesNoEmptyKitFile() = runTest(dispatcher) {
        val model = opened(vault())
        remove(model, laptop)
        model.leftForeground()
        val document = FakeDocument()
        model.kitLocationChosen(document)
        advanceUntilIdle()
        assertFalse(document.discarded)
        model.onCleared()
        assertTrue(document.discarded)
        assertNull(document.text)
    }

    @Test
    fun aSyncRefreshesTheListAndKeepsTheStep() = runTest(dispatcher) {
        val vault = vault()
        val model = opened(vault)
        model.askToRemoveDevice(laptop)
        val tablet = device("5555aaaa", 4u, "Sample tablet", "2026-12-28")
        vault.registry += tablet
        model.syncNow()
        advanceUntilIdle()
        assertEquals(DevicesStep.REMOVE to laptop, model.ui.value.devices?.run { step to target })
        assertEquals(tablet, model.ui.value.devices?.active?.first())
    }

    private fun vault(vararg registry: DeviceView = arrayOf(unnamed, laptop, phone)) = FakeVault(created = true).apply {
        syncServerUrl = SERVER
        syncRegistered = true
        this.registry = registry.toList()
    }

    private fun TestScope.unlocked(vault: FakeVault): VaultViewModel {
        val model = VaultViewModel(vault, { false }, { _, _ -> }, worker = dispatcher)
        unlock(model)
        return model
    }

    private fun TestScope.unlock(model: VaultViewModel) {
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
    }

    private fun TestScope.opened(vault: FakeVault): VaultViewModel {
        val model = unlocked(vault)
        if (model.ui.value.route == Route.DEVICES) return model
        model.openSettings()
        advanceUntilIdle()
        model.openDevices()
        advanceUntilIdle()
        return model
    }

    private fun TestScope.remove(model: VaultViewModel, device: DeviceView) {
        model.askToRemoveDevice(device)
        model.password(PASSWORD)
        model.removeDevice()
        advanceUntilIdle()
    }

    private fun device(
        id: String,
        entry: ULong,
        name: String?,
        addedOn: String?,
        thisDevice: Boolean = false,
        joinedBy: DeviceJoin = DeviceJoin.PAIRING,
    ) = DeviceView(id, thisDevice, joinedBy, entry, null, name, addedOn)

    private class FakeDocument(private val outcome: () -> String? = { "kit.txt" }) : BackupDocument {
        var text: String? = null
        var handed = ByteArray(0)
        var discarded = false

        override fun write(sealed: ByteArray): String? {
            handed = sealed
            return outcome().also { text = sealed.decodeToString() }
        }

        override fun discardIfEmpty() {
            discarded = true
        }
    }

    private companion object {
        const val SERVER = "https://vault.example.com"
        const val PASSWORD = "correct horse battery"
        const val NO_CONNECTION = "Obsidian could not finish this. Check your connection and try again."
    }
}
