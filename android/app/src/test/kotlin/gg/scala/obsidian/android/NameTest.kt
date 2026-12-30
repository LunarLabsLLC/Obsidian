package gg.scala.obsidian.android

import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-12-27
 */
@OptIn(ExperimentalCoroutinesApi::class)
class NameTest {
    private val dispatcher = StandardTestDispatcher()
    private val homelab = VaultView("homelab", "Homelab", true, VaultIcon.SERVER)

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun onlyAnOpenVaultIsRenamedAndOnlyChangesAreWritten() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.renameVault()
        assertEquals(Route.LIST, model.ui.value.route)

        model.open(homelab)
        model.renameVault()
        assertEquals(NameDraft("Homelab", homelab.id, VaultIcon.SERVER), model.ui.value.nameDraft)
        save(model)
        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(vault.vaultEdits.isEmpty())

        model.renameVault()
        model.typeName(" Lab ")
        save(model)
        model.renameVault()
        model.chooseVaultIcon(VaultIcon.PLANE)
        save(model)
        assertEquals(
            listOf(Triple(homelab.id, "Lab", null), Triple(homelab.id, "Lab", VaultIcon.PLANE)),
            vault.vaultEdits.toList(),
        )
        assertEquals(homelab.id, model.ui.value.selectedVaultId)
        assertTrue(homelab.copy(name = "Lab", icon = VaultIcon.PLANE) in model.ui.value.vaults)
        assertNull(model.ui.value.nameDraft)
    }

    @Test
    fun aVaultNeedsANameAndLeavingWritesNothing() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.open(homelab)
        model.renameVault()
        model.typeName("  ")
        assertFalse(model.ui.value.canSaveName)
        assertFalse(model.ui.value.removesName)
        save(model)
        assertEquals("  ", model.ui.value.nameDraft?.name)
        model.leaveName()
        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(vault.vaultEdits.isEmpty())
    }

    @Test
    fun theAccountNameIsSetAndRemoved() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.openSettings()
        model.changeAccountName()
        assertEquals(NameDraft(""), model.ui.value.nameDraft)
        assertFalse(model.ui.value.canSaveName)
        model.typeName(" Mara Demo ")
        save(model)
        assertEquals(Route.SETTINGS, model.ui.value.route)
        assertEquals("Mara Demo", model.ui.value.accountName)

        model.changeAccountName()
        model.typeName("")
        assertTrue(model.ui.value.removesName && model.ui.value.canSaveName)
        save(model)
        assertNull(model.ui.value.accountName)
        assertEquals(listOf("Mara Demo", null), vault.nameEdits.toList())
    }

    @Test
    fun aRefusedNameStaysInTheFieldUntilItIsChanged() = runTest(dispatcher) {
        val vault = vault().apply { failNameWith = ObsidianException.NameTooLong() }
        val model = unlocked(vault)
        model.open(homelab)
        model.renameVault()
        model.typeName("Too long")
        save(model)
        val tooLong = "This name is too long. Use a shorter one."
        val opened = NameDraft("Homelab", homelab.id, VaultIcon.SERVER)
        assertEquals(opened.copy(name = "Too long", refused = tooLong), model.ui.value.nameDraft)
        model.chooseVaultIcon(VaultIcon.PLANE)
        assertFalse(model.ui.value.canSaveName)

        vault.failNameWith = ObsidianException.Storage()
        model.typeName("Lab")
        assertTrue(model.ui.value.canSaveName)
        save(model)
        val failure = "Obsidian could not finish that. Try again."
        assertEquals(opened.copy(name = "Lab", icon = VaultIcon.PLANE, failure = failure), model.ui.value.nameDraft)
        assertNull(model.ui.value.error)

        vault.failNameWith = null
        save(model)
        assertEquals("Lab", vault.vaultEdits.single().second)
    }

    @Test
    fun savingHoldsTheDraftAndALockOrLeavingBeforeTheWriteDropsIt() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.openSettings()
        for (interrupt in listOf(model::leaveName, model::lock)) {
            model.changeAccountName()
            model.typeName("Mara")
            model.saveName()
            model.typeName("Changed")
            assertEquals(NameDraft("").copy(name = "Mara", saving = true), model.ui.value.nameDraft)
            assertFalse(model.ui.value.canSaveName)
            interrupt()
            advanceUntilIdle()
            assertNull(model.ui.value.nameDraft)
        }
        assertTrue(vault.nameEdits.isEmpty())
    }

    @Test
    fun aChangeFromAnotherDeviceIsKeptWhileTheScreenIsOpen() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.open(homelab)
        fun elsewhere(name: String, icon: VaultIcon) {
            vault.catalog = vault.catalog.map { if (it.id == homelab.id) it.copy(name = name, icon = icon) else it }
        }
        model.renameVault()
        model.chooseVaultIcon(VaultIcon.PLANE)
        elsewhere("Server room", VaultIcon.SERVER)
        save(model)
        model.renameVault()
        model.typeName("Lab")
        elsewhere("Server room", VaultIcon.HOME)
        save(model)
        model.renameVault()
        elsewhere("Cellar", VaultIcon.PEOPLE)
        save(model)
        assertEquals(
            listOf(Triple(homelab.id, "Server room", VaultIcon.PLANE), Triple(homelab.id, "Lab", null)),
            vault.vaultEdits.toList(),
        )

        model.leaveName()
        model.openSettings()
        model.changeAccountName()
        model.typeName("Mara")
        save(model)
        model.changeAccountName()
        vault.name = "Mara Demo"
        save(model)
        assertEquals(listOf<String?>("Mara"), vault.nameEdits.toList())
        assertEquals("Mara Demo", model.ui.value.accountName)
    }

    @Test
    fun aVaultWithoutAnIconOpensWithTheOneItShowsAndSavesOnlyItsName() = runTest(dispatcher) {
        val vault = vault()
        val personal = vault.catalog.first()
        val model = unlocked(vault)
        model.open(personal)
        model.renameVault()
        assertEquals(VaultIcon.HOME, model.ui.value.nameDraft?.icon)
        model.typeName("Mine")
        save(model)
        assertEquals(listOf(Triple(personal.id, "Mine", null)), vault.vaultEdits.toList())
    }

    @Test
    fun aSecondTapOnSaveWritesNothingMore() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.open(homelab)
        model.renameVault()
        model.typeName("Lab")
        model.saveName()
        save(model)
        model.saveName()
        advanceUntilIdle()
        assertEquals(1, vault.vaultEdits.size)
    }

    @Test
    fun aVaultDeletedElsewhereIsNamedAndLeavesTheList() = runTest(dispatcher) {
        val vault = vault()
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Router") }
        model.saveDraft()
        advanceUntilIdle()
        model.open(homelab)
        assertTrue(model.ui.value.items.isEmpty())
        model.renameVault()
        model.typeName("Lab")
        vault.catalog -= homelab
        repeat(2) {
            save(model)
            assertEquals("This vault was deleted.", model.ui.value.nameDraft?.failure)
            assertEquals("Lab", model.ui.value.nameDraft?.name)
        }
        assertEquals(vault.catalog, model.ui.value.vaults)
        model.leaveName()
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.selectedVaultId)
        assertEquals("Router", model.ui.value.items.single().title)
        assertNull(model.ui.value.error)
        assertTrue(vault.vaultEdits.isEmpty())
    }

    @Test
    fun aSavePressedDuringASyncWaitsForItAndSeesWhatItBrought() = runTest(dispatcher) {
        for (deleted in listOf(false, true)) {
            val vault = vault().apply {
                syncServerUrl = "https://sync.example.org"
                syncRegistered = true
            }
            val model = unlocked(vault)
            model.open(homelab)
            vault.syncResponse = {
                model.renameVault()
                model.typeName("Lab")
                model.saveName()
                dispatcher.scheduler.runCurrent()
                assertEquals(true, model.ui.value.nameDraft?.saving)
                if (deleted) vault.catalog -= homelab
                SyncNowOutcome.Synced
            }
            model.syncNow()
            advanceUntilIdle()
            assertEquals("This vault was deleted.".takeIf { deleted }, model.ui.value.nameDraft?.failure)
            assertEquals(if (deleted) Route.NAME else Route.LIST, model.ui.value.route)
            assertEquals(if (deleted) 0 else 1, vault.vaultEdits.size)
            assertEquals(vault.catalog, model.ui.value.vaults)
        }
    }

    private fun vault() = FakeVault(created = true).apply { catalog = catalog + homelab }

    private fun TestScope.unlocked(vault: FakeVault): VaultViewModel {
        val model = VaultViewModel(vault, { false }, { _, _ -> }, worker = dispatcher)
        model.password("correct horse battery")
        model.unlockWithPassword()
        advanceUntilIdle()
        return model
    }

    private fun VaultViewModel.open(vault: VaultView) {
        selectVault(vault.id)
        dispatcher.scheduler.advanceUntilIdle()
    }

    private fun TestScope.save(model: VaultViewModel) {
        model.saveName()
        advanceUntilIdle()
    }
}
