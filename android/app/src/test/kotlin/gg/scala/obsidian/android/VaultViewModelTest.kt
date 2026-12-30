package gg.scala.obsidian.android

import gg.scala.obsidian.android.vault.UnacceptedProtection
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachOutcome
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.FlaggedItemView
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.OpenedLogin
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.SecurityReportView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class VaultViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val copied = mutableListOf<Pair<String, String>>()

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    private fun model(vault: FakeVault, biometrics: Boolean = false) = VaultViewModel(
        session = vault,
        biometricsReady = { biometrics },
        copyToClipboard = { label, value -> copied += label to String(value) },
        worker = dispatcher,
    )

    @Test
    fun anEmptyDeviceStartsOnWelcomeAndAnExistingVaultOnUnlock() = runTest(dispatcher) {
        val fresh = model(FakeVault(created = false))
        fresh.start()
        advanceUntilIdle()
        assertEquals(Route.WELCOME, fresh.ui.value.route)
        fresh.startCreate()
        assertEquals(Route.CREATE, fresh.ui.value.route)
        fresh.password("correct horse battery")
        fresh.backToWelcome()
        assertEquals(Route.WELCOME, fresh.ui.value.route)
        assertEquals("", fresh.ui.value.password)

        val returning = model(FakeVault(created = true).also { it.enrolled = true }, biometrics = true)
        returning.start()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, returning.ui.value.route)
        assertTrue(returning.ui.value.biometricOffered)
    }

    @Test
    fun creationRefusesMismatchedAndWeakPasswords() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse")
        model.repeat("correct hors")
        model.createVault()
        advanceUntilIdle()
        assertEquals("The two passwords are different.", model.ui.value.error)
        assertEquals(Field.REPEAT, model.ui.value.errorField)
        assertNull(vault.createdWith)

        val weak = FakeVault(strength = PasswordStrength.WEAK)
        val weakModel = model(weak)
        weakModel.start()
        advanceUntilIdle()
        weakModel.startCreate()
        weakModel.password("12345678")
        weakModel.repeat("12345678")
        weakModel.createVault()
        advanceUntilIdle()
        assertEquals("This password is too weak to protect a vault.", weakModel.ui.value.error)
        assertEquals(Field.PASSWORD, weakModel.ui.value.errorField)
        assertNull(weak.createdWith)

        val fair = FakeVault(strength = PasswordStrength.FAIR)
        val fairModel = model(fair)
        fairModel.start()
        advanceUntilIdle()
        fairModel.startCreate()
        fairModel.password("Tr0ub4dour&3")
        fairModel.repeat("Tr0ub4dour&3")
        fairModel.createVault()
        advanceUntilIdle()
        assertEquals(
            "This password is rated Fair. Make it longer or add another unrelated word " +
                "until it is rated Good.",
            fairModel.ui.value.error,
        )
        assertEquals(Field.PASSWORD, fairModel.ui.value.errorField)
        assertNull(fair.createdWith)
    }

    @Test
    fun creatingAVaultShowsTheRecoveryKeyBeforeTheList() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        model.repeat("correct horse battery")
        model.createVault()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        assertEquals("aaaa bbbb cccc dddd", model.ui.value.recoveryKey)
        assertEquals("", model.ui.value.password)

        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)
    }

    @Test
    fun aSavedLoginIsListedSearchableAndKeepsItsPasswordOnEdit() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)

        model.newLogin()
        model.draft { it.copy(title = "Fastmail", username = "luna", password = "first", website = "https://mail.example") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("Login saved", model.ui.value.notice)
        assertEquals(listOf("Fastmail"), model.ui.value.items.map { it.title })

        model.search("fast")
        advanceUntilIdle()
        assertEquals(listOf("Fastmail"), model.ui.value.items.map { it.title })
        model.search("nothing")
        advanceUntilIdle()
        assertTrue(model.ui.value.items.isEmpty())

        model.search("")
        advanceUntilIdle()
        model.open(model.ui.value.items.single())
        advanceUntilIdle()
        model.editDetail()
        assertTrue(model.ui.value.draft!!.keepPassword)
        model.draft { it.copy(username = "luna@mail.example") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals("Changes saved", model.ui.value.notice)
        assertEquals("luna@mail.example", model.ui.value.detail!!.summary.subtitle)
        assertTrue(model.ui.value.detail!!.fields.any { it.name == "password" })
    }

    @Test
    fun aSavedPasswordShowsAFixedNumberOfDotsAndIsKeptUntilItIsChanged() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        for (password in listOf("x", "a much longer saved password")) {
            val item = addLogin(model, password)
            model.editDetail()
            val opened = model.ui.value.draft!!
            assertEquals(SAVED_PASSWORD, opened.passwordField)
            assertEquals("", opened.password)
            assertFalse(opened.removesPassword)

            model.draft { it.withPassword(it.passwordField).copy(revealPassword = true) }
            assertFalse(model.ui.value.draftDirty)
            model.draft { it.copy(username = "mara") }
            model.saveDraft()
            advanceUntilIdle()
            assertEquals("Changes saved", model.ui.value.notice)
            assertEquals(password, vault.savedPassword(item))
        }
    }

    @Test
    fun showingTheSavedPasswordIsNotAnEdit() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        assertTrue(vault.revealReads.isEmpty())

        model.reveal("password")
        runCurrent()
        assertEquals(listOf("password"), vault.revealReads)
        assertEquals("revealed-password", model.ui.value.revealedValue)
        model.draft { it.withPassword("revealed-password", "revealed-password") }
        assertEquals("", model.ui.value.draft!!.password)
        assertFalse(model.ui.value.draftDirty)

        val handed = vault.handed.size
        model.saveDraft()
        advanceUntilIdle()
        assertEquals("Changes saved", model.ui.value.notice)
        assertEquals(handed, vault.handed.size)
        assertEquals("first", vault.savedPassword(item))
        assertNull(model.ui.value.revealedValue)
    }

    @Test
    fun typingInAShownPasswordChangesTheRealText() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        model.reveal("password")
        runCurrent()
        val shown = model.ui.value.revealedValue!!

        model.draft { it.withPassword(shown + "1", shown) }
        model.draft { it.withPassword(shown, shown) }
        model.draft { it.withPassword(shown + "2", shown) }
        assertNull(model.ui.value.revealedValue)
        assertTrue(model.ui.value.draft!!.revealPassword)
        assertTrue(model.ui.value.draftDirty)
        model.reveal("password")
        runCurrent()
        assertNull(model.ui.value.revealedValue)

        model.saveDraft()
        advanceUntilIdle()
        assertEquals("revealed-password2", vault.savedPassword(item))
    }

    @Test
    fun aShownPasswordIsDroppedWhenItIsHiddenOrLeft() = runTest(dispatcher) {
        val leave = mapOf<String, (VaultViewModel) -> Unit>(
            "hide" to { it.reveal("password") },
            "cancel" to { it.cancelDraft() },
            "generator" to { it.openGenerator() },
            "lock" to { it.lock() },
            "background" to { it.leftForeground() },
        )
        for ((name, step) in leave) for (loaded in listOf(true, false)) {
            if (name == "hide" && !loaded) continue
            val model = unlocked(FakeVault(created = true))
            addLogin(model, "first")
            model.editDetail()
            model.reveal("password")
            if (loaded) {
                runCurrent()
                assertEquals("revealed-password", model.ui.value.revealedValue, name)
            }
            step(model)
            assertNull(model.ui.value.revealedValue, name)
            advanceUntilIdle()
            assertNull(model.ui.value.revealedValue, "$name, loaded: $loaded")
            if (name == "hide") {
                assertEquals(SAVED_PASSWORD, model.ui.value.draft!!.passwordField)
                assertFalse(model.ui.value.draftDirty)
            }
        }
    }

    @Test
    fun aFailedReadKeepsTheDotsAndALoginWithoutAPasswordReadsNothing() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        addLogin(model, "first")
        model.editDetail()
        vault.during = { throw ObsidianException.InvalidInput() }
        model.reveal("password")
        runCurrent()
        assertNull(model.ui.value.revealedValue)
        assertEquals("Check the values you entered.", model.ui.value.error)
        assertEquals(SAVED_PASSWORD, model.ui.value.draft!!.passwordField)
        model.cancelDraft()

        vault.revealReads.clear()
        addLogin(model, "")
        model.editDetail()
        assertFalse(model.ui.value.draft!!.keepPassword)
        model.reveal("password")
        advanceUntilIdle()
        assertTrue(vault.revealReads.isEmpty())
    }

    @Test
    fun typingReplacesTheSavedPasswordAndTheDotsAreNeverSaved() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        for ((fields, expected) in listOf(
            listOf(SAVED_PASSWORD + "n", SAVED_PASSWORD + "new") to "new",
            listOf("n" + SAVED_PASSWORD, "new") to "new",
            listOf(SAVED_PASSWORD.drop(4) + "•new•" + SAVED_PASSWORD.take(4)) to "•new•",
        )) {
            val item = addLogin(model, "first")
            model.editDetail()
            fields.forEach { typed -> model.draft { it.withPassword(typed) } }
            assertEquals(expected, model.ui.value.draft!!.passwordField)
            assertTrue(model.ui.value.draftDirty)
            model.saveDraft()
            advanceUntilIdle()
            assertEquals(expected, vault.savedPassword(item))
        }
    }

    @Test
    fun clearingTheSavedPasswordRemovesItAndCancellingKeepsIt() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        val clear = {
            model.editDetail()
            model.draft { it.withPassword(SAVED_PASSWORD.dropLast(1)) }
            assertEquals("", model.ui.value.draft!!.passwordField)
            assertTrue(model.ui.value.draft!!.removesPassword)
            assertTrue(model.ui.value.draftDirty)
        }

        clear()
        model.cancelDraft()
        assertEquals("first", vault.savedPassword(item))

        clear()
        model.saveDraft()
        advanceUntilIdle()
        assertNull(vault.savedPassword(item))

        model.editDetail()
        val empty = model.ui.value.draft!!
        assertEquals("", empty.passwordField)
        assertFalse(empty.removesPassword)
        model.draft { it.withPassword("second") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals("second", vault.savedPassword(item))
    }

    @Test
    fun theGeneratorLeavesTheSavedPasswordAloneUntilItsPasswordIsUsed() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        model.openGenerator()
        advanceUntilIdle()
        model.closeGenerator()
        assertEquals(SAVED_PASSWORD, model.ui.value.draft!!.passwordField)
        assertFalse(model.ui.value.draftDirty)

        model.openGenerator()
        advanceUntilIdle()
        model.useGenerated()
        val generated = model.ui.value.draft!!.passwordField
        assertTrue(generated.isNotEmpty() && generated != SAVED_PASSWORD)
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(generated, vault.savedPassword(item))
    }

    @Test
    fun anEmptyCatalogVaultCanBeSelectedAndUsedForNewLogins() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val work = VaultView("work", "Work", false)
        vault.catalog = listOf(work) + vault.catalog
        val model = unlocked(vault)
        assertEquals(vault.catalog, model.ui.value.vaults)
        assertNull(model.ui.value.selectedVaultId)

        model.newLogin()
        assertEquals(vault.personalVault(), model.ui.value.draft?.vaultId)
        model.draft { it.copy(title = "Personal mail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()
        model.search("mail")
        model.reveal("password")
        model.copy("password", "Password")
        runCurrent()
        assertEquals("revealed-password", model.ui.value.revealedValue)
        assertEquals("password", model.ui.value.copied)

        model.selectVault(work.id)
        assertEquals("", model.ui.value.query)
        assertNull(model.ui.value.detail)
        assertNull(model.ui.value.revealedValue)
        assertNull(model.ui.value.copied)
        advanceUntilIdle()
        assertEquals(work.id, model.ui.value.selectedVaultId)
        assertTrue(model.ui.value.items.isEmpty())

        model.selectVault("missing")
        model.newLogin()
        assertEquals(work.id, model.ui.value.draft?.vaultId)
        model.draft { it.copy(title = "Work mail") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(listOf(work.id), model.ui.value.items.map { it.vaultId })
        model.search("mail")
        advanceUntilIdle()
        assertEquals(listOf("Work mail"), model.ui.value.items.map { it.title })

        model.selectVault(null)
        advanceUntilIdle()
        assertNull(model.ui.value.selectedVaultId)
        assertEquals(setOf("Personal mail", "Work mail"), model.ui.value.items.map { it.title }.toSet())
    }

    @Test
    fun anEditFromAllItemsSavesBackToTheOriginalVault() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val work = VaultView("work", "Work", false)
        vault.catalog += work
        val model = unlocked(vault)
        model.selectVault(work.id)
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Work login", password = "first") }
        model.saveDraft()
        advanceUntilIdle()
        val original = model.ui.value.items.single()

        model.selectVault(null)
        advanceUntilIdle()
        model.open(original)
        advanceUntilIdle()
        model.editDetail()
        assertEquals(work.id, model.ui.value.draft?.vaultId)
        model.draft { it.copy(title = "Updated login", vaultId = vault.personalVault()) }
        model.saveDraft()
        advanceUntilIdle()

        val edited = model.ui.value.items.single()
        assertEquals(original.itemId, edited.itemId)
        assertEquals(work.id, edited.vaultId)
        assertEquals("Updated login", edited.title)
        assertEquals(edited, model.ui.value.detail?.summary)
        assertTrue(model.ui.value.detail!!.fields.any { it.name == "password" })
    }

    @Test
    fun draftChangesAndCancellationAreIgnoredFromTheMomentSaveIsRequested() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Mail") }

        vault.during = {
            model.draft { it.copy(title = "Changed during write") }
            model.cancelDraft()
            assertEquals("Mail", model.ui.value.draft?.title)
        }
        model.saveDraft()
        assertTrue(model.ui.value.draftSaving)
        model.draft { it.copy(title = "Changed before dispatch") }
        model.cancelDraft()
        advanceUntilIdle()

        assertEquals("Mail", model.ui.value.items.single().title)
        assertNull(model.ui.value.draft)
        assertFalse(model.ui.value.draftSaving)
    }

    @Test
    fun aDraftSaveKeepsTheUnlockGenerationFromBeforeDispatch() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Mail") }
        model.saveDraft()

        vault.lock()
        vault.unlockWithPassword(PASSWORD.toByteArray())
        advanceUntilIdle()

        assertTrue(vault.items(null).isEmpty())
        assertEquals("Mail", model.ui.value.draft?.title)
    }

    @Test
    fun loadsFromBeforeAScopeSwitchAreDroppedEvenAfterReturningToTheSameScope() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val work = VaultView("work", "Work", false)
        vault.catalog += work
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Personal login") }
        model.saveDraft()
        advanceUntilIdle()
        val personal = model.ui.value.items.single()

        vault.duringItems = {
            model.selectVault(work.id)
            model.selectVault(null)
            testScheduler.runCurrent()
        }
        model.search("missing")
        advanceUntilIdle()
        assertEquals("", model.ui.value.query)
        assertEquals(listOf(personal), model.ui.value.items)

        vault.duringItem = {
            model.selectVault(work.id)
            model.selectVault(null)
            testScheduler.runCurrent()
        }
        model.open(personal)
        advanceUntilIdle()
        assertNull(model.ui.value.detail)
        assertEquals(listOf(personal), model.ui.value.items)
        assertTrue(!model.ui.value.busy)
    }

    @Test
    fun lockingClearsTheCatalogAndScopeAndDropsALateSearch() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.selectVault(vault.personalVault())
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Personal login") }
        model.saveDraft()
        advanceUntilIdle()

        vault.duringItems = { model.lock() }
        model.search("login")
        advanceUntilIdle()
        assertStaysLocked(vault, model)
        assertTrue(model.ui.value.vaults.isEmpty())
        assertNull(model.ui.value.selectedVaultId)
        assertEquals("", model.ui.value.query)
        assertTrue(model.ui.value.items.isEmpty())
        assertNull(model.ui.value.detail)

        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(vault.catalog, model.ui.value.vaults)
        assertNull(model.ui.value.selectedVaultId)
        assertEquals(listOf("Personal login"), model.ui.value.items.map { it.title })
    }

    @Test
    fun securityChecksIgnoreSearchAndBreachesAndTrackIndividualDismissals() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.openSecurity()
        assertTrue(!model.ui.value.securityOpen)
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Shop", password = "first") }
        model.openSecurity()
        assertTrue(!model.ui.value.securityOpen)
        model.saveDraft()
        advanceUntilIdle()
        val item = model.ui.value.items.single()
        model.search("nothing")
        advanceUntilIdle()
        val reused = SecurityFindingView(SecurityCheck.REUSED, null, false)
        val weak = SecurityFindingView(SecurityCheck.WEAK, 1u, false)
        val breached = SecurityFindingView(SecurityCheck.BREACHED, null, true)
        val shop = SecurityEntryView(
            item.vaultId, "Personal", item.itemId, item.title, "", null, true,
            listOf(breached, reused, weak), listOf("other"),
        )
        vault.report = SecurityReportView(4u, listOf(
            shop.copy(itemId = "old", findings = listOf(breached)),
            shop.copy(itemId = "fair", findings = listOf(weak.copy(score = 2u))),
            shop.copy(itemId = "weak", findings = listOf(weak)),
            shop,
        ))
        model.openSecurity()
        advanceUntilIdle()
        val entries = model.ui.value.report!!.entries
        assertEquals(listOf(item.itemId, "weak", "fair"), entries.map { it.itemId })
        assertEquals(listOf(reused, weak), entries.first().findings)
        model.openFinding(entries.first())
        advanceUntilIdle()
        model.toggleFinding(breached)
        val hidden = reused.copy(dismissed = true)
        vault.report = SecurityReportView(1u, listOf(shop.copy(findings = listOf(hidden, weak))))
        model.toggleFinding(reused)
        advanceUntilIdle()
        assertEquals(listOf(hidden, weak), model.ui.value.securityEntry!!.findings)
        vault.report = SecurityReportView(1u, listOf(shop.copy(editable = false)))
        model.toggleFinding(hidden)
        advanceUntilIdle()
        model.toggleFinding(weak)
        model.editDetail()
        advanceUntilIdle()
        assertNull(model.ui.value.draft)
        assertEquals(listOf(SecurityCheck.REUSED to true, SecurityCheck.REUSED to false), vault.findingChanges)
        model.closeSecurity()
        assertNull(model.ui.value.report)
        assertNull(model.ui.value.detail)
        assertEquals("nothing", model.ui.value.query)
        assertTrue(model.ui.value.items.isEmpty())

        vault.report = SecurityReportView(1u, listOf(shop))
        model.openSecurity()
        advanceUntilIdle()
        model.openFinding(model.ui.value.report!!.entries.single())
        advanceUntilIdle()
        model.editDetail()
        model.draft { it.copy(password = "replacement") }
        vault.report = SecurityReportView(1u, emptyList())
        model.saveDraft()
        advanceUntilIdle()
        assertTrue(model.ui.value.securityOpen)
        assertNull(model.ui.value.detail)
        assertEquals(vault.report, model.ui.value.report)
    }

    @Test
    fun theListLabelsFollowTheVaultWithoutASecurityCheck() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        vault.flagged = listOf(FlaggedItemView("v", "shop", SecurityCheck.REUSED))
        val model = unlocked(vault)
        advanceUntilIdle()
        assertEquals(mapOf(("v" to "shop") to SecurityCheck.REUSED), model.ui.value.findings)

        vault.flagged = listOf(FlaggedItemView("v", "shop", SecurityCheck.BREACHED))
        model.openSecurity()
        advanceUntilIdle()
        model.closeSecurity()
        assertEquals(mapOf(("v" to "shop") to SecurityCheck.BREACHED), model.ui.value.findings)

        vault.flagged = emptyList()
        model.newLogin()
        model.draft { it.copy(title = "Shop", password = "replacement") }
        model.saveDraft()
        advanceUntilIdle()
        assertTrue(model.ui.value.findings.isEmpty())

        vault.flagged = listOf(FlaggedItemView("v", "shop", SecurityCheck.REUSED))
        model.openSecurity()
        advanceUntilIdle()
        assertEquals(1, model.ui.value.findings.size)
        model.lock()
        advanceUntilIdle()
        assertTrue(model.ui.value.findings.isEmpty())
    }

    @Test
    fun aNewerLabelRequestReplacesTheOnesStillWaiting() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Shop", password = "first") }
        model.saveDraft()
        advanceUntilIdle()
        val item = model.ui.value.items.single()
        val weak = SecurityFindingView(SecurityCheck.WEAK, 1u, false)
        vault.report = SecurityReportView(1u, listOf(SecurityEntryView(
            item.vaultId, "Personal", item.itemId, item.title, "", null, true, listOf(weak), emptyList(),
        )))
        model.openSecurity()
        advanceUntilIdle()
        model.openFinding(model.ui.value.report!!.entries.single())
        advanceUntilIdle()
        val before = vault.flaggedReads
        vault.flagged = listOf(FlaggedItemView(item.vaultId, item.itemId, SecurityCheck.REUSED))
        repeat(3) { model.toggleFinding(weak) }
        advanceUntilIdle()
        assertEquals(3, vault.findingChanges.size)
        assertEquals(1, vault.flaggedReads - before)
        assertEquals(mapOf((item.vaultId to item.itemId) to SecurityCheck.REUSED), model.ui.value.findings)
    }

    @Test
    fun manualChecksRevalidateTheDisplayedPlanAndOnlyShowMatchingCachedHits() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val hit = SecurityFindingView(SecurityCheck.BREACHED, null, false)
        val weak = SecurityFindingView(SecurityCheck.WEAK, 1u, false)
        val entry = SecurityEntryView("v", "Personal", "i", "Mail", "", null, false, listOf(hit, weak), emptyList())
        vault.report = SecurityReportView(2u, listOf(entry))
        val source = requireNotNull(vault.plan.source)
        vault.coverage = BreachCoverageView(source, 0u, 123uL, false)
        model.openSecurity()
        advanceUntilIdle()
        fun findings() = model.ui.value.report!!.entries.single().findings
        assertEquals(listOf(weak), findings())
        val pending = vault.plan
        vault.plan = pending.copy(lookups = 1u)
        model.checkBreaches(pending)
        advanceUntilIdle()
        assertTrue(vault.approvals.isEmpty())
        assertEquals(vault.plan, model.ui.value.breachPlan)
        model.checkBreaches(pending)
        advanceUntilIdle()
        assertTrue(vault.approvals.isEmpty())
        vault.check = {
            assertEquals(BreachConsentState.ON, it.consent)
            assertEquals(it, model.ui.value.runningCheck)
            vault.coverage = BreachCoverageView(source, 1u, null, true)
            BreachRunView(BreachOutcome.PARTIAL, source, 1u, 0u, emptyList())
        }
        model.checkBreaches(vault.plan)
        advanceUntilIdle()
        assertTrue(model.ui.value.coverage!!.incomplete)
        assertTrue(model.ui.value.breachNotice!!.contains("no usable answer"))
        vault.check = {
            vault.coverage = BreachCoverageView(source, 0u, 123uL, false)
            BreachRunView(BreachOutcome.COMPLETED, source, 1u, 1u, emptyList())
        }
        model.checkBreaches(vault.plan)
        advanceUntilIdle()
        assertEquals(listOf(true), vault.approvals)
        assertNull(model.ui.value.breachNotice)
        vault.check = { error("A local refresh must not run a check") }
        model.closeSecurity()
        model.openSecurity()
        advanceUntilIdle()
        assertEquals(listOf(hit, weak), findings())
        assertEquals(123uL, model.ui.value.coverage!!.lastFinished)
        vault.report = vault.report.copy(checked = 3u)
        model.openSecurity()
        advanceUntilIdle()
        assertEquals(listOf(weak), findings())
        assertNull(model.ui.value.breachPlan)
        assertNull(model.ui.value.coverage)
        vault.report = vault.report.copy(checked = 2u)
        vault.coverage = vault.coverage!!.copy(source = "https://other.example")
        model.openSecurity()
        advanceUntilIdle()
        assertEquals(listOf(weak), findings())
        assertNull(model.ui.value.coverage)
        for (blocked in listOf(
            vault.plan.copy(refused = true), vault.plan.copy(policyUnknown = true),
            vault.plan.copy(source = null), vault.plan.copy(source = "https://other.example"),
        )) {
            vault.plan = blocked
            model.openSecurity()
            advanceUntilIdle()
            model.checkBreaches(blocked)
            advanceUntilIdle()
            assertNull(model.ui.value.coverage)
            assertEquals(listOf(weak), findings())
        }
        val previouslyDisplayed = requireNotNull(model.ui.value.breachPlan)
        vault.plan = previouslyDisplayed.copy(lookups = 2u)
        model.openSecurity()
        advanceUntilIdle()
        model.turnOffBreaches(previouslyDisplayed.copy(generation = previouslyDisplayed.generation + 1uL))
        advanceUntilIdle()
        assertEquals(listOf(true), vault.approvals)
        model.turnOffBreaches(previouslyDisplayed)
        advanceUntilIdle()
        assertEquals(listOf(true, false), vault.approvals)
        assertEquals(BreachConsentState.OFF, model.ui.value.breachPlan!!.consent)
        assertEquals(2u, model.ui.value.breachPlan!!.lookups)
    }

    @Test
    fun refusalAndLockNeverReportCompletion() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        vault.report = SecurityReportView(2u, emptyList())
        model.openSecurity()
        advanceUntilIdle()
        vault.check = { BreachRunView(BreachOutcome.REFUSED, it.source, 2u, 0u, emptyList()) }
        model.checkBreaches(vault.plan)
        advanceUntilIdle()
        assertTrue(model.ui.value.breachNotice!!.contains("refused"))
        vault.check = {
            testScheduler.runCurrent()
            model.turnOffBreaches(it)
            testScheduler.runCurrent()
            assertEquals(BreachConsentState.OFF, vault.plan.consent)
            BreachRunView(BreachOutcome.COMPLETED, it.source, 2u, 2u, emptyList())
        }
        model.checkBreaches(vault.plan)
        advanceUntilIdle()
        assertEquals(BreachConsentState.OFF, model.ui.value.breachPlan!!.consent)
        assertNull(model.ui.value.coverage)
        assertNull(model.ui.value.runningCheck)
        vault.check = {
            model.lock()
            BreachRunView(BreachOutcome.COMPLETED, it.source, 2u, 2u, emptyList())
        }
        model.checkBreaches(vault.plan)
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.report)
        assertNull(model.ui.value.breachPlan)
        assertNull(model.ui.value.runningCheck)
    }

    @Test
    fun aFailedOrInterruptedCheckNeverBecomesAnEmptyReport() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        vault.during = { throw ObsidianException.InvalidInput() }
        model.openSecurity()
        advanceUntilIdle()
        assertTrue(model.ui.value.error != null)
        assertNull(model.ui.value.report)
        vault.during = { model.lock() }
        model.openSecurity()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.report)
        assertTrue(!model.ui.value.securityOpen)
    }

    @Test
    fun revealTogglesAndCopyGoesThroughTheSensitiveClipboard() = runTest(dispatcher) {
        val model = model(FakeVault(created = true))
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()

        model.reveal("password")
        runCurrent()
        assertEquals("password", model.ui.value.revealedField)
        assertEquals("revealed-password", model.ui.value.revealedValue)
        model.reveal("password")
        assertNull(model.ui.value.revealedField)

        model.copy("password", "Password")
        advanceUntilIdle()
        assertEquals(listOf("Password" to "revealed-password"), copied)
        assertEquals("password", model.ui.value.copied)
        assertEquals("Password copied. $CLIPBOARD_NOTE", model.ui.value.notice)
        model.clearCopied()
        assertNull(model.ui.value.copied)
    }

    @Test
    fun aOneTimeCodeIsShownAndCopiedWithoutItsSecret() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        vault.seedLogin("Forge")
        vault.codeFields += "totp"
        val model = unlocked(vault)
        model.open(model.ui.value.items.single())
        advanceUntilIdle()

        model.reveal("totp")
        runCurrent()
        assertEquals("revealed-code-totp", model.ui.value.revealedValue)
        model.copy("totp", "One-time code")
        advanceUntilIdle()
        assertEquals(listOf("One-time code" to "revealed-code-totp"), copied)
        assertTrue(vault.revealReads.isEmpty())
        assertNull(model.ui.value.revealedField)
    }

    @Test
    fun fieldsThatShareANameAreToldApart() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        vault.seedLogin("Forge")
        vault.extraFields = listOf(
            ItemFieldView("password", "hidden", true, null, id = "saved"),
            ItemFieldView("password", "text", false, "hint", id = "a"),
            ItemFieldView("totp", "totp", true, null, 30u, "b"),
            ItemFieldView("totp", "totp", true, null, 30u, "c"),
        )
        val model = unlocked(vault)
        val item = model.ui.value.items.single()
        model.open(item)
        advanceUntilIdle()
        val view = assertNotNull(model.ui.value.detail)
        assertEquals(listOf("username", "url", "saved", "a", "b", "c"), view.fields.map(view::key))

        model.reveal("c")
        runCurrent()
        assertEquals("c", model.ui.value.revealedField)
        assertEquals("revealed-code-c", model.ui.value.revealedValue)
        model.copy("c", "One-time code")
        advanceUntilIdle()
        model.copyPassword(item)
        advanceUntilIdle()
        assertEquals(listOf("One-time code" to "revealed-code-c", "Password" to "revealed-saved"), copied)
        assertEquals(listOf("saved"), vault.revealReads)
    }

    @Test
    fun aShownCodeThatSharesItsNameTurnsOverAndStaysThroughASync() = runTest(dispatcher) {
        val vault = linkedVault()
        vault.extraFields = listOf("a", "b").map { ItemFieldView("totp", "totp", true, null, 1u, it) }
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.reveal("b")
        runCurrent()
        vault.revealedAs = "next"
        advanceTimeBy(1_001)
        assertEquals("next-code-b", model.ui.value.revealedValue)

        syncing(model, vault) {
            vault.revealedAs = "synced"
            vault.receiveChange(item) { it.copy(title = "Renamed") }
        }
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
        assertEquals("b", model.ui.value.revealedField)
        assertEquals("synced-code-b", model.ui.value.revealedValue)
    }

    @Test
    fun aCodeTurnsOverOnItsPeriod() {
        assertEquals(30_000L, codeMillisLeft(30u, 60_000L))
        assertEquals(1L, codeMillisLeft(30u, 89_999L))
    }

    @Test
    fun aRowCopiesItsPasswordWithoutOpeningTheItem() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val mail = vault.seedLogin("Mail")
        val model = unlocked(vault)
        val row = model.ui.value.items.single { it.itemId == mail }

        model.copyPassword(row)
        advanceUntilIdle()
        assertTrue(copied.isEmpty())
        assertEquals("Mail has no password", model.ui.value.notice)

        model.newLogin()
        model.draft { it.copy(title = "Forge", password = "fixture") }
        model.saveDraft()
        advanceUntilIdle()
        model.closeDetail()
        val forge = model.ui.value.items.single { it.title == "Forge" }
        model.copyPassword(forge)
        advanceUntilIdle()
        assertEquals(listOf("Password" to "revealed-password"), copied)
        assertEquals(forge, model.ui.value.copiedRow)
        assertNull(model.ui.value.detail)
        assertNull(model.ui.value.copied)
        assertTrue(vault.handed.last().all { it == 0.toByte() })
        model.clearCopied()
        assertNull(model.ui.value.copiedRow)
    }

    @Test
    fun aRowCopiesItsPasswordWhileADraftIsOpen() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Forge", password = "fixture") }
        model.saveDraft()
        advanceUntilIdle()
        val forge = model.ui.value.items.single()
        model.newLogin()
        model.draft { it.copy(title = "Unsaved", password = "typed") }
        val draft = model.ui.value.draft

        for (open in listOf({}, { model.openGenerator() })) {
            open()
            advanceUntilIdle()
            val generator = model.ui.value.generator
            copied.clear()
            model.clearCopied()
            model.copyPassword(forge)
            advanceUntilIdle()
            assertEquals(listOf("Password" to "revealed-password"), copied)
            assertEquals(forge, model.ui.value.copiedRow)
            assertEquals(Route.EDIT, model.ui.value.route)
            assertEquals(draft, model.ui.value.draft)
            assertTrue(model.ui.value.draftDirty)
            assertEquals(generator, model.ui.value.generator)
        }

        copied.clear()
        vault.duringItem = { model.lock() }
        model.copyPassword(forge)
        advanceUntilIdle()
        assertTrue(copied.isEmpty())
    }

    @Test
    fun aRowCopyIsDroppedWhenTheVaultLocksOrTheRowIsGone() = runTest(dispatcher) {
        for (leave in listOf<(VaultViewModel) -> Unit>(
            { it.lock() }, { it.search("nothing") }, { it.openSettings() }, { it.newLogin() },
        )) {
            val vault = FakeVault(created = true)
            val model = unlocked(vault)
            model.newLogin()
            model.draft { it.copy(title = "Forge", password = "fixture") }
            model.saveDraft()
            advanceUntilIdle()
            val forge = model.ui.value.items.single()
            vault.duringItem = { leave(model) }
            model.copyPassword(forge)
            advanceUntilIdle()
            assertTrue(copied.isEmpty())
            assertNull(model.ui.value.copiedRow)
        }
    }

    @Test
    fun aCopyWaitingForMainIsDroppedAfterNavigationOrNativeRelock() = runTest(dispatcher) {
        fun assertCopyDropped(scenario: String, invalidate: (VaultViewModel, FakeVault) -> Unit) {
            val vault = FakeVault(created = true)
            val worker = StandardTestDispatcher(TestCoroutineScheduler())
            val model = VaultViewModel(
                session = vault,
                biometricsReady = { false },
                copyToClipboard = { label, value -> copied += label to String(value) },
                worker = worker,
            )
            model.password(PASSWORD)
            model.unlockWithPassword()
            runCurrent()
            worker.scheduler.runCurrent()
            runCurrent()
            model.newLogin()
            model.draft { it.copy(title = "Mail", password = "fixture") }
            model.saveDraft()
            runCurrent()
            worker.scheduler.runCurrent()
            runCurrent()
            val item = requireNotNull(model.ui.value.detail) { "$scenario: detail was not loaded" }.summary

            val handed = vault.handed.size
            model.copy("password", "Password", item)
            runCurrent()
            worker.scheduler.runCurrent()
            assertEquals(handed + 1, vault.handed.size, "$scenario: worker did not return the secret")
            val revealed = vault.handed.last()
            assertTrue(revealed.any { it != 0.toByte() }, "$scenario: secret was already wiped")
            assertTrue(copied.isEmpty(), "$scenario: clipboard was written before invalidation")

            invalidate(model, vault)
            runCurrent()
            worker.scheduler.runCurrent()
            runCurrent()

            assertTrue(copied.isEmpty(), "$scenario: clipboard was written after invalidation")
            assertNull(model.ui.value.copied, "$scenario: copy feedback was shown")
            assertTrue(revealed.all { it == 0.toByte() }, "$scenario: secret was not wiped")
        }

        assertCopyDropped("settings round trip") { model, _ ->
            model.openSettings()
            assertEquals(Route.SETTINGS, model.ui.value.route)
            model.closeSettings()
        }
        assertCopyDropped("native relock") { _, vault ->
            vault.lock()
            vault.locked = false
        }
        assertCopyDropped("detail close") { model, _ ->
            model.closeDetail()
        }
    }

    @Test
    fun revealingAgainStartsAFreshDeadline() = runTest(dispatcher) {
        val model = model(FakeVault(created = true))
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()

        model.reveal("password")
        runCurrent()
        advanceTimeBy(10_000)
        model.reveal("password")
        assertNull(model.ui.value.revealedValue)
        model.reveal("password")
        runCurrent()
        advanceTimeBy(14_999)
        runCurrent()
        assertEquals("revealed-password", model.ui.value.revealedValue)
        advanceTimeBy(1)
        runCurrent()
        assertNull(model.ui.value.revealedValue)
        assertNull(model.ui.value.revealedField)
    }

    @Test
    fun aWrongPasswordReadsAsAdviceAndLockingClearsTheState() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        vault.failUnlockWith = ObsidianException.WrongCredential()
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(model.ui.value.error!!.startsWith("That password did not unlock this vault."))

        vault.failUnlockWith = null
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(1, model.ui.value.items.size)

        model.lock()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(model.ui.value.items.isEmpty())
        assertNull(model.ui.value.detail)
        assertTrue(vault.locked)
    }

    @Test
    fun leavingTheForegroundLocksAndDropsEverythingOnScreen() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()
        model.reveal("password")
        runCurrent()
        assertEquals("revealed-password", model.ui.value.revealedValue)
        model.editDetail()
        model.draft { it.copy(password = "unsaved secret") }
        assertNull(model.ui.value.revealedValue)

        model.leftForeground()
        assertTrue(vault.locked)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.revealedValue)
        assertNull(model.ui.value.revealedField)
        assertNull(model.ui.value.detail)
        assertNull(model.ui.value.draft)
        assertEquals("", model.ui.value.password)
    }

    @Test
    fun leavingTheForegroundBeforeAVaultExistsReturnsToWelcome() = runTest(dispatcher) {
        val vault = FakeVault(created = false)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        model.leftForeground()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertEquals("", model.ui.value.password)
    }

    @Test
    fun everyByteArrayHandedToTheCoreIsZeroedAfterUse() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()
        model.reveal("password")
        runCurrent()
        model.copy("password", "Password")
        advanceUntilIdle()

        assertTrue(vault.handed.size >= 4)
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })
    }

    @Test
    fun aLockWhileAFieldIsBeingRevealedKeepsThePlaintextOffTheFreshState() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }
        model.saveDraft()
        advanceUntilIdle()

        vault.during = { model.lock() }
        model.reveal("password")
        runCurrent()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.revealedValue)
        assertNull(model.ui.value.revealedField)
        assertNull(model.ui.value.detail)
        assertTrue(!model.ui.value.busy)
        assertTrue(vault.locked)
    }

    @Test
    fun anUnlockTheUserLeftDoesNotStayOpenBehindTheUnlockScreen() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")

        vault.during = { model.lock() }
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.password)
        assertTrue(model.ui.value.items.isEmpty())
        assertTrue(vault.locked)
    }

    @Test
    fun aLockWhileADraftIsBeingSavedLeavesNothingBehind() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Fastmail", password = "first") }

        vault.during = { model.lock() }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.draft)
        assertNull(model.ui.value.detail)
        assertNull(model.ui.value.notice)
        assertTrue(model.ui.value.items.isEmpty())
        assertTrue(vault.locked)
    }

    @Test
    fun aLockWhileAVaultIsBeingCreatedKeepsTheRecoveryKeyForTheNextUnlock() = runTest(dispatcher) {
        val vault = FakeVault(created = false)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        model.repeat("correct horse battery")

        vault.during = { model.lock() }
        model.createVault()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)
        assertTrue(vault.locked)

        model.password("correct horse battery")
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        assertEquals("aaaa bbbb cccc dddd", model.ui.value.recoveryKey)
    }

    @Test
    fun theRecoveryKeyComesBackAfterLeavingItAndIsGoneOnceSaved() = runTest(dispatcher) {
        val vault = FakeVault(created = false)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        model.repeat("correct horse battery")
        model.createVault()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)

        model.leftForeground()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)

        model.password("correct horse battery")
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        assertEquals("aaaa bbbb cccc dddd", model.ui.value.recoveryKey)

        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)

        model.leftForeground()
        model.password("correct horse battery")
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)
    }

    @Test
    fun workTheLockLeftBehindDoesNotLockAVaultTheUserHasUnlockedAgain() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password("correct horse battery")
        vault.during = {
            model.lock()
            model.password("correct horse battery")
            model.unlockWithPassword()
            testScheduler.runCurrent()
        }
        model.unlockWithPassword()
        advanceUntilIdle()

        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(!vault.locked)
    }

    @Test
    fun anUnlockThatLandsInsideTheLockEndsWithTheCoreLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val worker = StandardTestDispatcher(TestCoroutineScheduler())
        val model = VaultViewModel(
            session = vault,
            biometricsReady = { false },
            copyToClipboard = { label, value -> copied += label to String(value) },
            worker = worker,
        )
        model.start()
        worker.scheduler.advanceUntilIdle()
        advanceUntilIdle()
        model.password("correct horse battery")
        model.unlockWithPassword()
        runCurrent()

        vault.whileLocking = {
            repeat(STEPS) {
                worker.scheduler.advanceUntilIdle()
                testScheduler.runCurrent()
            }
        }
        model.lock()
        advanceUntilIdle()

        assertTrue(vault.locked)
        assertEquals(Route.UNLOCK, model.ui.value.route)
    }

    @Test
    fun aRevealThatLandsAfterAnotherItemIsOpenedIsDropped() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        for (title in listOf("Fastmail", "Git Forge")) {
            model.newLogin()
            model.draft { it.copy(title = title, password = "secret-$title") }
            model.saveDraft()
            advanceUntilIdle()
        }
        val items = model.ui.value.items
        val other = items.first { it.title == "Git Forge" }
        model.open(items.first { it.title == "Fastmail" })
        advanceUntilIdle()

        vault.during = {
            model.open(other)
            testScheduler.runCurrent()
        }
        model.reveal("password")
        runCurrent()

        assertEquals("Git Forge", model.ui.value.detail?.summary?.title)
        assertNull(model.ui.value.revealedField)
        assertNull(model.ui.value.revealedValue)
    }

    @Test
    fun aDraftCountsAsChangedOnlyWhenAFieldIsEdited() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()

        model.newLogin()
        assertTrue(!model.ui.value.draftDirty)
        model.draft { it.copy(revealPassword = true) }
        assertTrue(!model.ui.value.draftDirty)
        model.draft { it.copy(title = "Fastmail") }
        assertTrue(model.ui.value.draftDirty)
        model.cancelDraft()
        assertTrue(!model.ui.value.draftDirty)
    }

    @Test
    fun anItemOpenedDuringEditingDoesNotReplaceThePreviousDetail() = runTest(dispatcher) {
        val model = model(FakeVault(created = true))
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.unlockWithPassword()
        advanceUntilIdle()
        for (title in listOf("Fastmail", "Git Forge")) {
            model.newLogin()
            model.draft { it.copy(title = title) }
            model.saveDraft()
            advanceUntilIdle()
        }

        val other = model.ui.value.items.first { it.title == "Fastmail" }
        model.editDetail()
        model.open(other)
        model.draft { it.copy(title = "Renamed Git Forge") }
        advanceUntilIdle()

        assertEquals(Route.EDIT, model.ui.value.route)
        assertEquals("Renamed Git Forge", model.ui.value.draft?.title)
        assertTrue(model.ui.value.draftDirty)
        model.cancelDraft()
        assertEquals("Git Forge", model.ui.value.detail?.summary?.title)
    }

    @Test
    fun staleOrUnresolvedEditTargetsNeverOpenAnEditor() = runTest(dispatcher) {
        val model = unlocked(FakeVault(created = true))
        model.newLogin()
        model.draft { it.copy(title = "Fastmail") }
        model.saveDraft()
        advanceUntilIdle()
        val item = model.ui.value.detail!!.summary

        model.editDetail(item.copy(vaultId = "another-vault"))
        assertNull(model.ui.value.draft)

        model.editDetail(item)
        advanceUntilIdle()
        assertEquals(item.itemId, model.ui.value.draft?.itemId)
        model.cancelDraft()

        assertFalse(model.ui.value.copy(editableVaultId = "another-vault").canEditDetail)
    }

    @Test
    fun aLoginWithoutNativeWriteEligibilityCannotBeEditedOrSaved() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val work = VaultView("work", "Work", false)
        vault.catalog += work
        val model = unlocked(vault)
        model.selectVault(work.id)
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Work mail") }
        model.saveDraft()
        advanceUntilIdle()
        val item = model.ui.value.detail!!.summary

        model.editDetail(item)
        model.draft { it.copy(title = "Changed") }
        vault.readOnlyVaults = setOf(work.id)
        model.saveDraft()
        advanceUntilIdle()
        assertEquals("Work mail", vault.items(null).single().title)
        assertEquals("Changed", model.ui.value.draft?.title)
        model.cancelDraft()

        model.open(item)
        advanceUntilIdle()
        assertFalse(model.ui.value.canEditDetail)
        model.editDetail()
        assertNull(model.ui.value.draft)

        vault.readOnlyVaults = emptySet()
        vault.catalog = vault.catalog.filterNot { it.id == work.id }
        model.open(item)
        advanceUntilIdle()
        assertFalse(model.ui.value.canEditDetail)
    }

    @Test
    fun deviceUnlockStaysOffUntilItIsChosen() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        assertTrue(model.ui.value.screenLockReady)
        assertTrue(!model.ui.value.deviceUnlock)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.createVault()
        advanceUntilIdle()
        assertNull(model.ui.value.error)
        model.lock()
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertTrue(vault.enrolledWith.isEmpty())
        model.lock()
        assertTrue(!model.ui.value.biometricOffered)
    }

    @Test
    fun choosingDeviceUnlockWhileCreatingEnrolsWithThePasswordJustTyped() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.deviceUnlock(true)
        model.createVault()
        advanceUntilIdle()
        assertEquals(listOf(PASSWORD), vault.enrolledWith)
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        assertNull(model.ui.value.error)
        assertWiped(vault)

        model.lock()
        assertTrue(model.ui.value.biometricOffered)
        assertTrue(!model.ui.value.deviceUnlock)
    }

    @Test
    fun creationGoesOnAndSaysSoWhenDeviceUnlockIsNotTurnedOn() = runTest(dispatcher) {
        for (refusal in listOf(
            UnacceptedProtection(),
            ObsidianException.DeviceKey(DeviceKeyException.Cancelled()),
        )) {
            val vault = FakeVault().also { it.failEnrolWith = refusal }
            val model = model(vault, biometrics = true)
            model.start()
            advanceUntilIdle()
            model.startCreate()
            model.password(PASSWORD)
            model.repeat(PASSWORD)
            model.deviceUnlock(true)
            model.createVault()
            advanceUntilIdle()
            assertEquals(1, vault.enrolledWith.size)
            assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
            assertEquals(
                "Device unlock was not turned on. Your vault was created and your master password " +
                    "unlocks it. You can turn it on later in Settings.",
                model.ui.value.error,
            )
            assertWiped(vault)
        }
    }

    @Test
    fun settingsTurnDeviceUnlockOnWithTheMasterPassword() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        model.turnOnDeviceUnlock()
        advanceUntilIdle()
        assertEquals(listOf(PASSWORD), vault.enrolledWith)
        assertEquals(Route.SETTINGS, model.ui.value.route)
        assertEquals(ProtectionLevel.TEE, model.ui.value.protection)
        assertEquals("Device unlock is on", model.ui.value.notice)
        assertEquals("", model.ui.value.password)
        assertWiped(vault)

        model.lock()
        assertTrue(model.ui.value.biometricOffered)
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
    }

    @Test
    fun deviceUnlockStaysBusyUntilTheKeyAnswers() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        model.turnOnDeviceUnlock()
        advanceUntilIdle()
        model.lock()

        vault.failUnlockWith = ObsidianException.DeviceKey(DeviceKeyException.Cancelled())
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(false, model.ui.value.busy)
        assertEquals(Route.UNLOCK, model.ui.value.route)

        vault.failUnlockWith = null
        vault.during = { assertTrue(model.ui.value.busy) }
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(false, model.ui.value.busy)
        assertEquals(Route.LIST, model.ui.value.route)
    }

    @Test
    fun everyRefusalToTurnOnDeviceUnlockIsShown() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        val refusals = listOf(
            ObsidianException.WrongCredential() to "That is not the master password",
            DeviceKeyException.Unavailable() to "keystore is unavailable",
            ObsidianException.DeviceKey(DeviceKeyException.Cancelled()) to "did not confirm",
            ObsidianException.DeviceKey(DeviceKeyException.Failed()) to "refused the key",
            UnacceptedProtection() to "Device unlock is not available on this device.",
        )
        for ((refusal, words) in refusals) {
            vault.failEnrolWith = refusal
            model.turnOnDeviceUnlock()
            advanceUntilIdle()
            assertEquals(Route.DEVICE_UNLOCK, model.ui.value.route)
            assertTrue(model.ui.value.error!!.contains(words), "$refusal: ${model.ui.value.error}")
            assertEquals(
                Field.PASSWORD.takeIf { refusal is ObsidianException.WrongCredential },
                model.ui.value.errorField,
            )
            assertNull(model.ui.value.protection)
            assertTrue(!vault.locked)
        }
        assertWiped(vault)
    }

    @Test
    fun anInvalidatedDeviceKeyIsDroppedAndThePasswordTakesOver() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        assertTrue(model.ui.value.biometricOffered)
        vault.failUnlockWith = ObsidianException.DeviceKey(DeviceKeyException.Invalidated())
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertTrue(!vault.enrolled)
        assertTrue(!model.ui.value.biometricOffered)
        assertTrue(model.ui.value.deviceUnlockOff!!.contains("lock or biometrics changed"))
        assertNull(model.ui.value.error)

        vault.failUnlockWith = null
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
    }

    @Test
    fun aDeviceKeyAndroidDroppedIsReportedBeforeItIsOffered() = runTest(dispatcher) {
        for ((screenLock, reason) in mapOf(
            true to "lock or biometrics changed",
            false to "lock was removed",
        )) {
            val vault = FakeVault(created = true).also { it.keyLost = true }
            val model = model(vault, biometrics = screenLock)
            model.start()
            advanceUntilIdle()
            model.startCreate()
            assertTrue(!model.ui.value.biometricOffered)
            assertTrue(model.ui.value.deviceUnlockOff!!.contains(reason))
        }
    }

    @Test
    fun theDeviceUnlockOffNoticeStaysUntilItIsDismissed() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.keyLost = true }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        val shown = model.ui.value.deviceUnlockOff
        assertTrue(shown != null)

        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(shown, model.ui.value.deviceUnlockOff)
        vault.keyLost = false
        model.lock()
        assertEquals(shown, model.ui.value.deviceUnlockOff)

        vault.keyLost = true
        model.dismissDeviceUnlockOff()
        assertNull(model.ui.value.deviceUnlockOff)
        model.lock()
        assertNull(model.ui.value.deviceUnlockOff)
    }

    @Test
    fun turningDeviceUnlockOnAgainEndsTheNoticeAndReportsTheNextLoss() = runTest(dispatcher) {
        for (dismissed in listOf(false, true)) {
            val vault = FakeVault(created = true).also { it.keyLost = true }
            val model = model(vault, biometrics = true)
            model.start()
            advanceUntilIdle()
            model.startCreate()
            if (dismissed) model.dismissDeviceUnlockOff()
            model.password(PASSWORD)
            model.unlockWithPassword()
            advanceUntilIdle()
            model.openSettings()
            advanceUntilIdle()
            model.askToChangeDeviceUnlock()
            model.password(PASSWORD)
            model.turnOnDeviceUnlock()
            advanceUntilIdle()
            assertEquals("Device unlock is on", model.ui.value.notice)
            assertNull(model.ui.value.deviceUnlockOff)

            vault.forgetDeviceKey()
            model.lock()
            assertTrue(model.ui.value.deviceUnlockOff != null, "dismissed before: $dismissed")
        }
    }

    @Test
    fun aLockWhileTheDeviceKeyIsBeingEnrolledLeavesTheVaultLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        vault.whileEnrolling = { model.lock() }
        model.turnOnDeviceUnlock()
        advanceUntilIdle()
        assertEquals(1, vault.enrolledWith.size)
        assertStaysLocked(vault, model)
    }

    @Test
    fun aLockWhileANewVaultEnrolsItsDeviceKeyLeavesTheVaultLocked() = runTest(dispatcher) {
        for (beforeEnrolment in listOf(true, false)) {
            val vault = FakeVault()
            val model = model(vault, biometrics = true)
            model.start()
            advanceUntilIdle()
            model.startCreate()
            model.password(PASSWORD)
            model.repeat(PASSWORD)
            model.deviceUnlock(true)
            if (beforeEnrolment) {
                vault.during = { model.lock() }
            } else {
                vault.whileEnrolling = { model.lock() }
            }
            model.createVault()
            advanceUntilIdle()
            assertEquals(if (beforeEnrolment) 0 else 1, vault.enrolledWith.size)
            assertEquals("", model.ui.value.recoveryKey)
            assertStaysLocked(vault, model)
        }
    }

    @Test
    fun leavingWhileTheDeviceKeyAsksLeavesTheVaultLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        vault.during = { model.leftForeground() }
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(vault.locked)
    }

    @Test
    fun aDeviceKeyFromBeforeOperationBoundKeysIsReportedAsOutdated() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also {
            it.keyLost = true
            it.keyOutdated = true
        }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        assertTrue(!model.ui.value.biometricOffered)
        assertTrue(model.ui.value.deviceUnlockOff!!.contains("every time it uses the device key"))
    }

    @Test
    fun enrolmentThatFinishesAfterTheStepWasLeftDoesNotPullTheUserBack() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        vault.whileEnrolling = {
            model.leaveDeviceUnlock()
            model.closeSettings()
        }
        model.turnOnDeviceUnlock()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.notice)
        assertEquals("", model.ui.value.password)
    }

    @Test
    fun aStaleInvalidationKeepsTheKeyANewerUnlockHolds() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        vault.during = {
            model.lock()
            model.password(PASSWORD)
            model.unlockWithPassword()
            testScheduler.runCurrent()
            throw ObsidianException.DeviceKey(DeviceKeyException.Invalidated())
        }
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertTrue(vault.enrolled)
        assertTrue(!vault.locked)
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.error)
    }

    @Test
    fun settingsTurnDeviceUnlockOffWithTheMasterPassword() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        for ((refusal, words) in listOf(
            ObsidianException.WrongCredential() to "That is not the master password",
            ObsidianException.Storage() to "Device unlock was not turned off. Try again.",
        )) {
            vault.failRemoveWith = refusal
            model.turnOffDeviceUnlock()
            advanceUntilIdle()
            assertEquals(Route.DEVICE_UNLOCK, model.ui.value.route)
            assertTrue(model.ui.value.error!!.contains(words), "$refusal: ${model.ui.value.error}")
            assertEquals(ProtectionLevel.TEE, model.ui.value.protection)
        }

        vault.failRemoveWith = null
        model.turnOffDeviceUnlock()
        advanceUntilIdle()
        assertTrue(!vault.enrolled)
        assertEquals(Route.SETTINGS, model.ui.value.route)
        assertNull(model.ui.value.protection)
        assertEquals("Device unlock is off", model.ui.value.notice)
        assertEquals("", model.ui.value.password)
        assertWiped(vault)
    }

    @Test
    fun aLockWhileDeviceUnlockIsTurnedOffLeavesTheVaultLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        vault.during = { model.lock() }
        model.turnOffDeviceUnlock()
        advanceUntilIdle()
        assertStaysLocked(vault, model)
    }

    @Test
    fun generatorHidesItsResultAndWipesReplacedBytes() = runTest(dispatcher) {
        val first = "abcdefghijklmnopqrst".toByteArray()
        val second = "abcdefgh".toByteArray()
        val vault = FakeVault(created = true)
        vault.generatePassword = { length -> if (length == 20) first else second }
        val model = unlocked(vault)

        model.search("mail")
        advanceUntilIdle()
        model.openGenerator()
        assertNull(model.ui.value.generator)
        model.newLogin()
        model.openGenerator()
        runCurrent()
        assertEquals(GeneratorOptions(), model.ui.value.generator?.options)
        assertNull(model.ui.value.generator?.revealed)
        model.toggleGeneratedReveal()
        assertEquals("abcdefghijklmnopqrst", model.ui.value.generator?.revealed)
        model.toggleGeneratedReveal()
        assertNull(model.ui.value.generator?.revealed)

        model.regenerate { it.copy(length = 8) }
        assertTrue(first.all { it == 0.toByte() })
        runCurrent()
        model.toggleGeneratedReveal()
        assertEquals("abcdefgh", model.ui.value.generator?.revealed)
        model.closeGenerator()
        assertTrue(second.all { it == 0.toByte() })
        assertTrue(copied.isEmpty())
        assertEquals("mail", model.ui.value.query)
        model.leftForeground()
        assertNull(model.ui.value.generator)
        assertEquals(Route.UNLOCK, model.ui.value.route)
    }

    @Test
    fun editorGenerationChangesOnlyTheDraftAndOnlyOnUse() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        val original = model.ui.value.draft

        model.openGenerator()
        runCurrent()
        model.closeGenerator()
        assertEquals(original, model.ui.value.draft)
        assertTrue(!model.ui.value.draftDirty)

        model.openGenerator()
        runCurrent()
        model.useGenerated()
        assertEquals("a".repeat(20), model.ui.value.draft?.password)
        assertTrue(model.ui.value.draftDirty)
        assertTrue(model.ui.value.draft?.revealPassword == false)
        assertNull(model.ui.value.generator)
        assertTrue(vault.items(null).isEmpty())
    }

    @Test
    fun replacementDismissalAndLockWipeLateGeneratorResults() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val replaced = ByteArray(20) { 65 }
        val dismissed = ByteArray(20) { 66 }
        val locked = ByteArray(20) { 67 }
        vault.generatePassword = { length ->
            if (length == 20) {
                model.regenerate { it.copy(length = 8) }
                replaced
            } else {
                ByteArray(8) { 97 }
            }
        }
        model.newLogin()
        model.openGenerator()
        runCurrent()
        assertTrue(replaced.all { it == 0.toByte() })
        model.toggleGeneratedReveal()
        assertEquals("aaaaaaaa", model.ui.value.generator?.revealed)

        model.closeGenerator()
        vault.generatePassword = {
            model.closeGenerator()
            dismissed
        }
        model.openGenerator()
        runCurrent()
        assertTrue(dismissed.all { it == 0.toByte() })
        assertNull(model.ui.value.generator)
        assertEquals("", model.ui.value.draft?.password)

        vault.generatePassword = {
            model.leftForeground()
            locked
        }
        model.openGenerator()
        runCurrent()
        assertTrue(locked.all { it == 0.toByte() })
        assertNull(model.ui.value.generator)
        assertNull(model.ui.value.draft)
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.generator)
    }

    @Test
    fun unlockChecksTheLinkBeforeSyncing() = runTest(dispatcher) {
        for ((server, registered) in listOf(null to false, SYNC_SERVER to false, null to true, "" to true)) {
            val vault = FakeVault(created = true).apply {
                syncServerUrl = server
                syncRegistered = registered
            }
            val model = unlocked(vault)
            assertEquals(Route.LIST, model.ui.value.route)
            assertEquals(1, vault.syncStatusReads)
            assertEquals(0, vault.syncCalls)
            assertFalse(model.ui.value.syncLinked)
            assertFalse(model.ui.value.syncing)
        }

        val vault = linkedVault()
        val model = model(vault)
        vault.seedLogin("Local")
        vault.syncResponse = {
            assertEquals(Route.LIST, model.ui.value.route)
            assertEquals(listOf("Local"), model.ui.value.items.map { it.title })
            maintenance("Scheduled work")
        }
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(1, vault.syncCalls)
        assertEquals(maintenance("Scheduled work"), model.ui.value.syncOutcome)
    }

    @Test
    fun retriesKeepMaintenanceUntilTheOutcomeAndReplaceEvenWithBlankMessages() = runTest(dispatcher) {
        val vault = linkedVault().apply { syncResponse = { maintenance("First message") } }
        val model = unlocked(vault)
        model.openSettings()
        advanceUntilIdle()
        val entry = model.ui.value.maintenanceEntry
        assertTrue(entry != null)

        for (banner in listOf("Another message", " \n ", null)) {
            val previous = model.ui.value.syncOutcome
            val calls = vault.syncCalls
            vault.syncResponse = { maintenance(banner) }
            model.syncNow()
            model.syncNow()
            assertTrue(model.ui.value.syncing)
            assertFalse(model.ui.value.busy)
            assertEquals(previous, model.ui.value.syncOutcome)
            advanceUntilIdle()
            assertEquals(calls + 1, vault.syncCalls)
            assertEquals(entry, model.ui.value.maintenanceEntry)
            assertEquals(maintenance(banner?.takeUnless(String::isBlank)), model.ui.value.syncOutcome)
        }

        vault.syncResponse = { SyncNowOutcome.Synced }
        model.syncNow()
        advanceUntilIdle()
        assertEquals(SyncNowOutcome.Synced, model.ui.value.syncOutcome)
        assertFalse(model.ui.value.syncing)
        assertNull(model.ui.value.maintenanceEntry)
    }

    @Test
    fun syncRefreshesTheVaultCatalogWithoutRetargetingADraft() = runTest(dispatcher) {
        val original = VaultView("original", "Original", true)
        val added = VaultView("added", "Added", true)
        val vault = linkedVault().apply { catalog = catalog + original }
        val model = unlocked(vault)
        model.selectVault(original.id)
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Draft") }

        vault.syncResponse = {
            vault.catalog = vault.catalog - original + added
            SyncNowOutcome.Synced
        }
        model.syncNow()
        advanceUntilIdle()

        assertNull(model.ui.value.selectedVaultId)
        assertTrue(added in model.ui.value.vaults)
        assertFalse(original in model.ui.value.vaults)
        assertEquals(original.id, model.ui.value.draft?.vaultId)
    }

    @Test
    fun theAccountNameAndVaultIconsFollowSyncAndLeaveWithTheLock() = runTest(dispatcher) {
        val vault = linkedVault().apply { name = "Mara Demo" }
        val model = unlocked(vault)
        assertEquals("Mara Demo", model.ui.value.accountName)
        val personal = vault.catalog.single()

        vault.syncResponse = {
            vault.name = null
            vault.catalog = listOf(personal.copy(icon = VaultIcon.PLANE))
            SyncNowOutcome.Synced
        }
        model.syncNow()
        advanceUntilIdle()
        assertNull(model.ui.value.accountName)
        assertEquals(VaultIcon.PLANE, model.ui.value.vaults.single().icon)

        vault.syncResponse = {
            vault.name = "Mara"
            SyncNowOutcome.Synced
        }
        model.syncNow()
        advanceUntilIdle()
        assertEquals("Mara", model.ui.value.accountName)
        model.lock()
        assertNull(model.ui.value.accountName)
        assertTrue(model.ui.value.vaults.isEmpty())
    }

    @Test
    fun anEditTellsTheLibraryWhatItOpenedWith() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Old", username = "old", website = "old.example", note = "old note") }
        model.saveDraft()
        advanceUntilIdle()
        val id = vault.items(null).single().itemId
        assertNull(vault.savedLogin(id).opened)

        model.editDetail()
        model.draft { it.copy(title = "Written") }
        vault.itemFailure = ObsidianException.NotAllowed()
        model.saveDraft()
        advanceUntilIdle()
        val opened = OpenedLogin("Old", "old", model.ui.value.draft!!.website, model.ui.value.draft!!.note)
        assertEquals(opened, vault.savedLogin(id).opened)

        vault.itemFailure = null
        model.draft { it.copy(title = "Old") }
        model.saveDraft()
        advanceUntilIdle()
        assertEquals(opened.copy(title = "Written"), vault.savedLogin(id).opened)
        assertNull(model.ui.value.draft)
    }

    private fun TestScope.syncing(model: VaultViewModel, vault: FakeVault, change: () -> Unit) {
        vault.syncResponse = {
            change()
            SyncNowOutcome.Synced
        }
        model.syncNow()
        runCurrent()
        assertFalse(model.ui.value.syncing)
        assertNull(model.ui.value.error)
    }

    @Test
    fun aSyncUpdatesTheOpenLoginAndAShownPasswordStillHidesInTime() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.reveal("password")
        runCurrent()
        val started = model.ui.value.revealStartedAtNanos

        syncing(model, vault) {
            vault.revealedAs = "synced"
            vault.receiveChange(item) { it.copy(title = "Renamed", username = "mara", password = "second".toByteArray()) }
            model.copy("password", "Password")
        }
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
        assertEquals("password", model.ui.value.revealedField)
        assertEquals("synced-password", model.ui.value.revealedValue)
        assertEquals(started, model.ui.value.revealStartedAtNanos)
        assertEquals(listOf("Password" to "synced-password"), copied)
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })

        advanceTimeBy(REVEAL_MILLIS + 1)
        assertNull(model.ui.value.revealedValue)
        assertEquals("password", model.ui.value.expiredReveal)
        model.editDetail()
        assertEquals("Renamed", model.ui.value.draft!!.title)
        assertEquals("mara", model.ui.value.draft!!.username)
    }

    @Test
    fun aSyncThatChangesNothingLeavesTheOpenLoginAlone() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        addLogin(model, "first")
        model.reveal("password")
        runCurrent()
        val before = model.ui.value

        syncing(model, vault) {}
        assertSame(before.detail, model.ui.value.detail)
        assertEquals(before.copy(syncOutcome = SyncNowOutcome.Synced), model.ui.value)
    }

    @Test
    fun aPasswordRemovedElsewhereIsNoLongerShown() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.reveal("password")
        runCurrent()

        syncing(model, vault) { vault.receiveChange(item) { it.copy(password = ByteArray(0)) } }
        assertNull(model.ui.value.detail!!.password)
        assertNull(model.ui.value.revealedField)
        assertNull(model.ui.value.revealedValue)
    }

    @Test
    fun aLoginTrashedOrDeletedElsewhereClosesItsPage() = runTest(dispatcher) {
        for (deleted in listOf(true, false)) for (editing in listOf(true, false)) {
            val name = "deleted: $deleted, editing: $editing"
            val vault = linkedVault()
            val model = unlocked(vault)
            val item = addLogin(model, "first")
            if (editing) model.editDetail()

            syncing(model, vault) { if (deleted) vault.receiveDeletion(item) else vault.trashed.add(item) }
            if (editing) {
                assertEquals(item, model.ui.value.draft?.itemId, name)
                model.cancelDraft()
                runCurrent()
            }
            assertNull(model.ui.value.detail, name)
            assertNull(model.ui.value.editableVaultId, name)
            assertNull(model.ui.value.error, name)
            assertEquals(Route.LIST, model.ui.value.route, name)
        }
    }

    @Test
    fun aLoginTappedWhileASyncMovesItToTrashDoesNotOpen() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        val row = model.ui.value.items.single()
        model.closeDetail()

        vault.syncResponse = {
            model.open(row)
            testScheduler.runCurrent()
            vault.trashed.add(item)
            SyncNowOutcome.Synced
        }
        model.syncNow()
        advanceUntilIdle()
        assertEquals(item, vault.itemReads.last())
        assertNull(model.ui.value.detail)
        assertFalse(model.ui.value.detailLoading)
        assertTrue(model.ui.value.items.isEmpty())
    }

    @Test
    fun leavingAnEditorAfterAFailedReadDoesNotOpenALoginTrashedElsewhere() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        vault.itemFailure = ObsidianException.NotAllowed()
        model.saveDraft()
        advanceUntilIdle()
        vault.itemFailure = null
        model.draft { it.copy(username = "newer") }
        syncing(model, vault) { vault.trashed.add(item) }
        assertEquals(item, model.ui.value.draft?.itemId)

        model.cancelDraft()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.detail)
        assertFalse(model.ui.value.detailLoading)
    }

    @Test
    fun anOlderRefreshDoesNotReplaceANewerOne() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        vault.duringItem = {
            syncing(model, vault) { vault.receiveChange(item) { it.copy(title = "Renamed") } }
            assertEquals("Renamed", model.ui.value.detail!!.summary.title)
        }

        model.cancelDraft()
        advanceUntilIdle()
        assertNull(vault.duringItem)
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
    }

    @Test
    fun aPasswordHiddenDuringARefreshStaysHidden() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        addLogin(model, "first")
        model.reveal("password")
        runCurrent()
        assertEquals("revealed-password", model.ui.value.revealedValue)

        vault.during = { model.reveal("password") }
        syncing(model, vault) {}
        assertNull(vault.during)
        assertNull(model.ui.value.revealedField)
        assertNull(model.ui.value.revealedValue)
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })
    }

    @Test
    fun cancellingDuringASyncWaitsForItInsteadOfFailing() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()

        syncing(model, vault) {
            model.cancelDraft()
            testScheduler.runCurrent()
            assertNull(model.ui.value.error)
            vault.receiveChange(item) { it.copy(title = "Renamed") }
        }
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
    }

    @Test
    fun aSearchKeepsTheOpenLoginThatItDoesNotFindOpenAfterASync() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.search("nothing")
        runCurrent()

        syncing(model, vault) { vault.receiveChange(item) { it.copy(title = "Renamed") } }
        assertTrue(model.ui.value.items.isEmpty())
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
    }

    @Test
    fun aSyncLeavesAnOpenEditorAloneAndCancellingShowsTheSyncedLogin() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        model.editDetail()
        model.draft { it.copy(username = "typed") }
        val draft = model.ui.value.draft
        val shown = model.ui.value.detail

        syncing(model, vault) { vault.receiveChange(item) { it.copy(title = "Renamed") } }
        assertSame(draft, model.ui.value.draft)
        assertSame(shown, model.ui.value.detail)
        assertTrue(model.ui.value.draftDirty)

        model.cancelDraft()
        runCurrent()
        assertEquals("Renamed", model.ui.value.detail!!.summary.title)
        model.editDetail()
        assertEquals("Renamed", model.ui.value.draft!!.title)
    }

    @Test
    fun aFindingTrashedElsewhereLeavesTheSecurityCheckWithItsPage() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val item = addLogin(model, "first")
        vault.report = SecurityReportView(1u, listOf(SecurityEntryView(
            vault.personalVault(), "Personal", item, "Example Mail", "", null, true,
            listOf(SecurityFindingView(SecurityCheck.WEAK, 1u, false)), emptyList(),
        )))
        model.openSecurity()
        advanceUntilIdle()
        model.openFinding(model.ui.value.report!!.entries.single())
        advanceUntilIdle()
        assertEquals(item, model.ui.value.detail!!.summary.itemId)

        syncing(model, vault) {
            vault.trashed.add(item)
            vault.report = SecurityReportView(0u, emptyList())
        }
        assertNull(model.ui.value.detail)
        assertTrue(model.ui.value.report!!.entries.isEmpty())
    }

    @Test
    fun aPasswordShownInTheEditorIsNotReportedAsHiddenAfterTheSave() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        addLogin(model, "first")
        model.editDetail()
        model.reveal("password")
        runCurrent()
        assertEquals("revealed-password", model.ui.value.revealedValue)
        model.draft { it.copy(username = "mara") }
        model.saveDraft()
        runCurrent()
        assertNull(model.ui.value.revealedValue)

        advanceUntilIdle()
        assertEquals("mara", model.ui.value.detail!!.summary.subtitle)
        assertNull(model.ui.value.expiredReveal)
    }

    @Test
    fun aFailedDetailReadAfterCreateKeepsTheCommittedId() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        model.draft { it.copy(title = "Saved once") }
        vault.itemFailure = ObsidianException.NotAllowed()
        model.saveDraft()
        advanceUntilIdle()

        val committed = vault.items(null).single().itemId
        assertEquals(committed, model.ui.value.draft?.itemId)
        vault.itemFailure = null
        model.saveDraft()
        advanceUntilIdle()

        assertEquals(committed, vault.items(null).single().itemId)
        assertNull(model.ui.value.draft)
    }

    @Test
    fun aPasswordClearedAfterAFailedDetailReadIsRemoved() = runTest(dispatcher) {
        for (existing in listOf(true, false)) {
            val vault = FakeVault(created = true)
            val model = unlocked(vault)
            if (existing) {
                addLogin(model, "")
                model.editDetail()
            } else {
                model.newLogin()
                model.draft { it.copy(title = "Saved once") }
            }
            model.draft { it.withPassword("first") }
            vault.itemFailure = ObsidianException.NotAllowed()
            model.saveDraft()
            advanceUntilIdle()
            val item = vault.items(null).single().itemId
            assertEquals("first", vault.savedPassword(item))
            assertEquals("first", model.ui.value.draft!!.passwordField)

            vault.itemFailure = null
            model.draft { it.withPassword("") }
            model.saveDraft()
            advanceUntilIdle()
            assertEquals("Changes saved", model.ui.value.notice)
            assertEquals(item, vault.items(null).single().itemId)
            assertNull(vault.savedPassword(item), "existing: $existing")
        }
    }

    @Test
    fun aWrittenPasswordIsNotWrittenAgainOverANewerOne() = runTest(dispatcher) {
        for (typed in listOf(null, "second", "")) {
            val vault = linkedVault()
            val model = unlocked(vault)
            val item = addLogin(model, "old")
            model.editDetail()
            model.draft { it.withPassword("first") }
            vault.itemFailure = ObsidianException.NotAllowed()
            model.saveDraft()
            advanceUntilIdle()
            assertEquals("first", vault.savedPassword(item))
            vault.itemFailure = null
            model.draft { it.copy(note = "typed") }
            syncing(model, vault) { vault.receiveChange(item) { it.copy(password = "newer".toByteArray()) } }

            if (typed != null) {
                model.draft { it.withPassword(typed) }
                vault.during = { throw ObsidianException.InvalidInput() }
                model.saveDraft()
                advanceUntilIdle()
                assertEquals("newer", vault.savedPassword(item), typed)
            }
            model.saveDraft()
            advanceUntilIdle()
            assertNull(model.ui.value.draft, typed)
            assertEquals("typed", vault.savedLogin(item).note)
            assertEquals((typed ?: "newer").ifEmpty { null }, vault.savedPassword(item), typed)
            assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })
        }

        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        val item = addLogin(model, "old")
        model.editDetail()
        vault.itemFailure = ObsidianException.NotAllowed()
        for (typed in listOf("first", "second", "first")) {
            model.draft { it.withPassword(typed) }
            model.saveDraft()
            advanceUntilIdle()
            assertEquals(typed, vault.savedPassword(item))
        }
    }

    @Test
    fun theStateNeverPrintsASecret() {
        val secret = "marker"
        val draft = LoginDraft(password = secret, writtenPassword = secret)
        val generator = GeneratorState(revealed = secret)
        val state = VaultUiState(
            password = secret,
            repeat = secret,
            recoveryKey = secret,
            revealedValue = secret,
            generator = generator,
            draft = draft,
        )
        for (printed in listOf(draft, generator, state)) {
            assertFalse(printed.toString().contains(secret), printed::class.simpleName)
        }
    }

    @Test
    fun aSavedLoginCountsAsUnchangedAfterAFailedDetailReadUntilItIsTypedInAgain() = runTest(dispatcher) {
        for (existing in listOf(true, false)) {
            val vault = FakeVault(created = true)
            val model = unlocked(vault)
            if (existing) {
                addLogin(model, "first")
                model.editDetail()
            } else {
                model.newLogin()
            }
            model.draft { it.copy(title = "Written") }
            assertTrue(model.ui.value.draftDirty)
            vault.itemFailure = ObsidianException.NotAllowed()
            model.saveDraft()
            advanceUntilIdle()
            assertEquals("Written", vault.items(null).single().title)
            assertEquals(Route.EDIT, model.ui.value.route)
            assertFalse(model.ui.value.draftDirty, "existing: $existing")

            model.draft { it.copy(title = "Typed later") }
            assertTrue(model.ui.value.draftDirty)
        }
    }

    @Test
    fun leavingAnEditorAfterAFailedDetailReadNeverEditsOldValues() = runTest(dispatcher) {
        for (existing in listOf(true, false)) for (readable in listOf(true, false)) {
            val name = "existing: $existing, readable: $readable"
            val vault = FakeVault(created = true)
            val model = unlocked(vault)
            if (existing) {
                addLogin(model, "first")
                model.editDetail()
            } else {
                model.newLogin()
            }
            model.draft { it.copy(title = "Written", username = "written") }
            vault.itemFailure = ObsidianException.NotAllowed()
            model.saveDraft()
            advanceUntilIdle()
            val item = model.ui.value.items.single()
            assertEquals("Written", item.title, name)

            if (readable) vault.itemFailure = null
            model.draft { it.copy(username = "newer") }
            model.cancelDraft()
            assertNull(model.ui.value.detail, name)
            advanceUntilIdle()
            if (!readable) {
                assertNull(model.ui.value.detail, name)
                assertEquals("Obsidian could not finish that. Try again.", model.ui.value.error, name)
                model.editDetail()
                assertNull(model.ui.value.draft, name)
                vault.itemFailure = null
                model.open(item)
                advanceUntilIdle()
            }
            assertEquals("written", model.ui.value.detail!!.summary.subtitle, name)
            model.editDetail()
            assertEquals("Written", model.ui.value.draft!!.title, name)
            assertEquals("written", model.ui.value.draft!!.username, name)
        }
    }

    @Test
    fun failedSyncRefreshesTheCurrentQueryWithoutDiscardingDrafts() = runTest(dispatcher) {
        val vault = linkedVault().apply { syncResponse = { maintenance("Scheduled work") } }
        val model = unlocked(vault)
        model.search("match")
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Local match") }
        val draft = model.ui.value.draft
        val failures = listOf(ObsidianException.SyncTransport(), ObsidianException.SyncHttp(503u.toUShort()))

        for ((index, failure) in failures.withIndex()) {
            vault.syncResponse = {
                vault.receiveLogin("Remote match $index")
                vault.receiveLogin("Other")
                throw failure
            }
            model.syncNow()
            advanceUntilIdle()

            assertTrue(model.ui.value.syncLinked)
            assertFalse(model.ui.value.syncing)
            assertNull(model.ui.value.syncOutcome)
            assertNull(model.ui.value.maintenanceEntry)
            assertNull(model.ui.value.error)
            assertEquals(draft, model.ui.value.draft)
            assertEquals("match", vault.queries.last())
            assertEquals(index + 1, model.ui.value.items.size)
            assertTrue(model.ui.value.items.all { it.title.startsWith("Remote match") })

            vault.syncResponse = { maintenance("Still working") }
            model.syncNow()
            advanceUntilIdle()
        }
        model.saveDraft()
        advanceUntilIdle()
        assertTrue(model.ui.value.items.any { it.title == "Local match" })
        assertEquals(maintenance("Still working"), model.ui.value.syncOutcome)
    }

    @Test
    fun aSaveRequestedDuringRetryKeepsTheSelectedVault() = runTest(dispatcher) {
        val work = VaultView("work", "Work", false)
        val vault = linkedVault().apply {
            catalog += work
            syncResponse = { maintenance("Scheduled work") }
        }
        val model = unlocked(vault)
        val testScheduler = testScheduler
        model.selectVault(work.id)
        advanceUntilIdle()
        model.newLogin()
        model.draft { it.copy(title = "Queued") }
        vault.syncResponse = {
            model.saveDraft()
            testScheduler.runCurrent()
            assertTrue(model.ui.value.draftSaving)
            assertTrue(model.ui.value.items.isEmpty())
            vault.receiveLogin("Personal update")
            maintenance(null)
        }
        model.syncNow()
        advanceUntilIdle()
        assertEquals("Queued", model.ui.value.items.single().title)
        assertEquals(work.id, model.ui.value.items.single().vaultId)
        assertEquals(setOf("Personal update", "Queued"), vault.items(null).map { it.title }.toSet())
        assertFalse(model.ui.value.draftSaving)
        assertEquals(maintenance(null), model.ui.value.syncOutcome)
    }

    @Test
    fun aQueuedSaveLeavesNewerAndReplacementDraftsInTheEditor() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val scheduler = testScheduler
        for (replace in listOf(false, true)) {
            model.newLogin()
            model.draft { it.copy(title = "Queued") }
            vault.syncResponse = {
                model.saveDraft()
                scheduler.runCurrent()
                assertTrue(model.ui.value.draftSaving)
                if (replace) {
                    model.cancelDraft()
                    model.newLogin()
                }
                model.draft { it.copy(title = "Keep editing") }
                SyncNowOutcome.Synced
            }
            model.syncNow()
            advanceUntilIdle()

            assertEquals(Route.EDIT, model.ui.value.route)
            assertEquals("Keep editing", model.ui.value.draft?.title)
            assertTrue(model.ui.value.draftDirty)
            assertFalse(model.ui.value.draftSaving)
            assertTrue(vault.items(null).isEmpty())
        }

        model.saveDraft()
        advanceUntilIdle()
        assertEquals(listOf("Keep editing"), model.ui.value.items.map { it.title })
        assertNull(model.ui.value.draft)
    }

    @Test
    fun aRejectedServerChangeKeepsTheCurrentLinkAndShowsTheRefusal() = runTest(dispatcher) {
        val vault = FakeVault(created = true).apply { syncResponse = { maintenance("First server") } }
        val model = unlocked(vault)
        model.turnOnSync(SYNC_SERVER)
        advanceUntilIdle()
        val entry = model.ui.value.maintenanceEntry
        assertTrue(entry != null)
        assertEquals(maintenance("First server"), model.ui.value.syncOutcome)
        assertEquals(0, vault.syncCalls)

        vault.syncResponse = {
            model.turnOnSync("https://other.example")
            assertEquals(maintenance("First server"), model.ui.value.syncOutcome)
            assertEquals(entry, model.ui.value.maintenanceEntry)
            assertTrue(model.ui.value.syncLinked)
            maintenance("Late reply from first server")
        }
        model.syncNow()
        advanceUntilIdle()

        assertEquals(SYNC_SERVER, vault.syncServerUrl)
        assertTrue(model.ui.value.syncLinked)
        assertFalse(model.ui.value.syncing)
        assertEquals(maintenance("First server"), model.ui.value.syncOutcome)
        assertEquals(entry, model.ui.value.maintenanceEntry)
        assertEquals("This vault is already linked to a different sync server.", model.ui.value.error)
    }

    @Test
    fun syncBusyDefersSearchAndCopyWhileTheQueryChangesImmediately() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val id = vault.seedLogin("First")
        model.open(vault.item(vault.personalVault(), id).summary)
        advanceUntilIdle()
        val scheduler = testScheduler
        vault.syncResponse = {
            model.search("other")
            assertEquals("other", model.ui.value.query)
            model.copy("password", "Password")
            scheduler.runCurrent()
            assertEquals("other", vault.queries.last())
            assertTrue(copied.isEmpty())
            assertNull(model.ui.value.error)
            vault.receiveLogin("Other")
            SyncNowOutcome.Synced
        }

        model.syncNow()
        advanceUntilIdle()
        assertEquals(listOf("Other"), model.ui.value.items.map { it.title })
        assertEquals(listOf("Password" to "revealed-password"), copied)
        assertEquals("password", model.ui.value.copied)
        assertWiped(vault)
    }

    @Test
    fun firstTabletSelectionWaitsForNativeBusyAndANewerSelectionWins() = runTest(dispatcher) {
        val vault = linkedVault()
        for (title in listOf("First", "Second")) {
            vault.seedLogin(title)
        }
        val model = unlocked(vault)
        val (first, second) = model.ui.value.items
        val scheduler = testScheduler

        for (replacement in listOf(null, second)) {
            model.closeDetail()
            vault.itemReads.clear()
            vault.syncResponse = {
                model.open(first)
                scheduler.runCurrent()
                assertEquals(listOf(first.itemId), vault.itemReads)
                assertTrue(model.ui.value.detailLoading)
                assertNull(model.ui.value.detail)
                assertNull(model.ui.value.error)
                if (replacement != null) {
                    model.open(replacement)
                    scheduler.runCurrent()
                }
                SyncNowOutcome.Synced
            }

            model.syncNow()
            advanceUntilIdle()

            val selected = replacement ?: first
            assertEquals(selected, model.ui.value.detail?.summary)
            assertEquals(listOf(first.itemId, selected.itemId) + listOfNotNull(replacement?.itemId), vault.itemReads)
            assertFalse(model.ui.value.detailLoading)
            assertNull(model.ui.value.error)
        }
    }

    @Test
    fun nativeSyncBusyDefersRevealAndOnlyTheLatestFieldIsShown() = runTest(dispatcher) {
        val vault = linkedVault()
        vault.seedLogin("First")
        val model = unlocked(vault)
        model.open(model.ui.value.items.single())
        advanceUntilIdle()
        val scheduler = testScheduler
        vault.syncResponse = {
            model.reveal("password")
            scheduler.runCurrent()
            model.reveal("note")
            scheduler.runCurrent()
            assertEquals(listOf("password", "note"), vault.revealReads)
            assertNull(model.ui.value.revealedValue)
            assertNull(model.ui.value.error)
            SyncNowOutcome.Synced
        }

        model.syncNow()
        runCurrent()

        assertEquals("note", model.ui.value.revealedField)
        assertEquals("revealed-note", model.ui.value.revealedValue)
        assertEquals(listOf("password", "note", "note"), vault.revealReads)
        assertWiped(vault)
        advanceUntilIdle()
    }

    @Test
    fun securityCheckWaitsForNativeBusyAndOnlyTheReopenedScreenReadsAgain() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val scheduler = testScheduler
        vault.syncResponse = {
            model.openSecurity()
            scheduler.runCurrent()
            assertTrue(model.ui.value.securityLoading)
            assertNull(model.ui.value.report)
            assertNull(model.ui.value.error)
            model.closeSecurity()
            model.openSecurity()
            scheduler.runCurrent()
            assertEquals(2, vault.breachPlanReads)
            vault.report = SecurityReportView(2u, emptyList())
            SyncNowOutcome.Synced
        }

        model.syncNow()
        advanceUntilIdle()

        assertTrue(model.ui.value.securityOpen)
        assertFalse(model.ui.value.securityLoading)
        assertEquals(vault.report, model.ui.value.report)
        assertEquals(vault.plan, model.ui.value.breachPlan)
        assertEquals(3, vault.breachPlanReads)
        assertNull(model.ui.value.error)
    }

    @Test
    fun leavingAndReturningToTheRetainedDetailDoesNotReviveADeferredCopy() = runTest(dispatcher) {
        val vault = linkedVault()
        vault.seedLogin("First")
        val model = unlocked(vault)
        model.open(model.ui.value.items.single())
        advanceUntilIdle()
        val detail = requireNotNull(model.ui.value.detail)
        val scheduler = testScheduler
        val visits: List<() -> Unit> = listOf(
            {
                model.openSettings()
                assertEquals(Route.SETTINGS, model.ui.value.route)
                model.closeSettings()
            },
            {
                model.editDetail()
                assertEquals(Route.EDIT, model.ui.value.route)
                model.cancelDraft()
            },
        )

        for (visit in visits) {
            vault.revealReads.clear()
            vault.syncResponse = {
                model.copy("password", "Password")
                scheduler.runCurrent()
                assertEquals(listOf("password"), vault.revealReads)
                visit()
                assertEquals(Route.LIST, model.ui.value.route)
                assertTrue(model.ui.value.detail === detail)
                SyncNowOutcome.Synced
            }

            model.syncNow()
            advanceUntilIdle()

            assertEquals(listOf("password"), vault.revealReads)
            assertTrue(copied.isEmpty())
            assertNull(model.ui.value.copied)
        }

        model.copy("password", "Password")
        advanceUntilIdle()
        assertEquals(listOf("Password" to "revealed-password"), copied)
        assertWiped(vault)
    }

    @Test
    fun aDeferredCopyIsDroppedWhenTheDetailClosesOrTheVaultLocks() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val id = vault.seedLogin("First")
        val scheduler = testScheduler
        for (lock in listOf(false, true)) {
            model.open(vault.item(vault.personalVault(), id).summary)
            advanceUntilIdle()
            vault.syncResponse = {
                model.copy("password", "Password")
                scheduler.runCurrent()
                if (lock) model.lock() else model.closeDetail()
                SyncNowOutcome.Synced
            }

            model.syncNow()
            advanceUntilIdle()
            assertNull(model.ui.value.detail)
            assertNull(model.ui.value.copied)
            assertTrue(copied.isEmpty())
        }
    }

    @Test
    fun aDeferredCopyCannotReadFromANewerNativeUnlock() = runTest(dispatcher) {
        val vault = linkedVault()
        vault.seedLogin("First")
        val model = unlocked(vault)
        model.open(model.ui.value.items.single())
        advanceUntilIdle()
        val detail = requireNotNull(model.ui.value.detail)
        val handed = vault.handed.size
        val scheduler = testScheduler
        vault.syncResponse = {
            model.copy("password", "Password", detail.summary)
            scheduler.runCurrent()
            assertEquals(listOf("password"), vault.revealReads)
            vault.duringItems = {
                vault.lock()
                vault.locked = false
            }
            SyncNowOutcome.Synced
        }

        model.syncNow()
        advanceUntilIdle()

        assertTrue(model.ui.value.detail === detail)
        assertEquals(listOf("password", "password"), vault.revealReads)
        assertEquals(handed, vault.handed.size)
        assertTrue(copied.isEmpty())
        assertNull(model.ui.value.copied)
    }

    @Test
    fun aCopyThatOutlivesItsDetailDuringTheNativeReadIsWiped() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val id = vault.seedLogin("First")
        model.open(vault.item(vault.personalVault(), id).summary)
        advanceUntilIdle()
        vault.during = model::closeDetail
        model.copy("password", "Password")
        advanceUntilIdle()
        assertNull(model.ui.value.copied)
        assertTrue(copied.isEmpty())
        assertWiped(vault)
    }

    @Test
    fun anOldSearchSuccessOrFailureCannotReplaceTheLatestSameQuery() = runTest(dispatcher) {
        val vault = linkedVault()
        val model = unlocked(vault)
        val scheduler = testScheduler
        for (fail in listOf(false, true)) {
            vault.duringItems = {
                vault.seedLogin("Match $fail")
                model.search("other")
                model.search("match")
                scheduler.runCurrent()
                if (fail) throw ObsidianException.InvalidInput()
            }
            model.search("match")
            advanceUntilIdle()
            assertNull(model.ui.value.error)
            assertTrue(model.ui.value.items.any { it.title == "Match $fail" })
        }
    }

    @Test
    fun aReplyAfterTheLinkChangesCannotRestoreTheNotice() = runTest(dispatcher) {
        val vault = linkedVault().apply { syncResponse = { maintenance("First account") } }
        val model = unlocked(vault)
        vault.syncResponse = {
            vault.syncAccountId = "new account"
            maintenance("Late reply from first account")
        }
        model.syncNow()
        advanceUntilIdle()
        assertTrue(model.ui.value.syncLinked)
        assertNull(model.ui.value.syncOutcome)
        assertNull(model.ui.value.maintenanceEntry)

        vault.syncResponse = {
            vault.syncRegistered = false
            maintenance("Late reply after unlink")
        }
        model.syncNow()
        advanceUntilIdle()
        assertFalse(model.ui.value.syncLinked)
        assertFalse(model.ui.value.syncing)
        assertNull(model.ui.value.syncOutcome)
        assertNull(model.ui.value.maintenanceEntry)
    }

    @Test
    fun lockingClearsMaintenanceAndAnOldReplyCannotOverwriteTheReopenedVault() = runTest(dispatcher) {
        val vault = linkedVault().apply { syncResponse = { maintenance("Scheduled work") } }
        val model = unlocked(vault)
        val testScheduler = testScheduler
        vault.syncResponse = {
            model.lock()
            assertFalse(model.ui.value.syncLinked)
            assertFalse(model.ui.value.syncing)
            assertNull(model.ui.value.syncOutcome)
            assertNull(model.ui.value.maintenanceEntry)

            vault.syncResponse = { SyncNowOutcome.Synced }
            model.password(PASSWORD)
            model.unlockWithPassword()
            testScheduler.runCurrent()
            assertEquals(Route.UNLOCK, model.ui.value.route)
            assertTrue(model.ui.value.busy)
            assertTrue(vault.locked)
            assertNull(model.ui.value.syncOutcome)
            maintenance("Reply from the previous unlock")
        }
        model.syncNow()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(SyncNowOutcome.Synced, model.ui.value.syncOutcome)
        assertNull(model.ui.value.maintenanceEntry)
    }

    private fun linkedVault() = FakeVault(created = true).apply {
        syncServerUrl = SYNC_SERVER
        syncRegistered = true
    }

    private fun maintenance(banner: String?) = SyncNowOutcome.Maintenance(banner)

    private fun TestScope.addLogin(model: VaultViewModel, password: String): String {
        model.newLogin()
        model.draft { it.copy(title = "Example Mail", password = password) }
        model.saveDraft()
        advanceUntilIdle()
        return model.ui.value.detail!!.summary.itemId
    }

    private fun TestScope.unlocked(vault: FakeVault): VaultViewModel {
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        return model
    }

    private fun TestScope.onTheDeviceUnlockStep(vault: FakeVault): VaultViewModel {
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.startCreate()
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        model.openSettings()
        advanceUntilIdle()
        assertEquals(Route.SETTINGS, model.ui.value.route)
        model.askToChangeDeviceUnlock()
        assertEquals(Route.DEVICE_UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.password)
        return model
    }

    private fun assertWiped(vault: FakeVault) =
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })

    private fun assertStaysLocked(vault: FakeVault, model: VaultViewModel) {
        assertTrue(vault.locked)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.password)
        assertNull(model.ui.value.error)
        assertNull(model.ui.value.notice)
        assertTrue(!model.ui.value.busy)
        assertWiped(vault)
    }

    @Test
    fun clearingTheViewModelClosesTheVault() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.onCleared()
        assertTrue(vault.closed)
    }

    private companion object {
        const val SYNC_SERVER = "https://vault.example"
        const val STEPS = 4
        const val PASSWORD = "correct horse battery"
    }
}
