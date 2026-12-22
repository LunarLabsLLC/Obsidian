package gg.scala.obsidian.android

import gg.scala.obsidian.android.vault.UnacceptedProtection
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachOutcome
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.SecurityReportView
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
import kotlin.test.assertNull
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
        assertEquals("Login saved", model.ui.value.notice, "the copy raised a notice of its own")
        model.clearCopied()
        assertNull(model.ui.value.copied)
    }

    @Test
    fun aCopyWaitingForMainIsDroppedAfterNavigationOrNativeRelock() = runTest(dispatcher) {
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
        val item = model.ui.value.detail!!.summary

        val invalidate = listOf<() -> Unit>(
            {
                model.openSettings()
                model.closeSettings()
            },
            {
                vault.lock()
                vault.unlockWithPassword(PASSWORD.toByteArray())
            },
            { model.closeDetail() },
        )
        for (change in invalidate) {
            val handed = vault.handed.size
            model.copy("password", "Password", item)
            runCurrent()
            worker.scheduler.runCurrent()
            assertEquals(handed + 1, vault.handed.size)
            val revealed = vault.handed.last()
            change()
            runCurrent()
            worker.scheduler.runCurrent()
            runCurrent()

            assertTrue(copied.isEmpty())
            assertNull(model.ui.value.copied)
            assertTrue(revealed.all { it == 0.toByte() })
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
    fun generatorKeepsItsResultAcrossTabsAndCopiesOnlyTheCurrentBytes() = runTest(dispatcher) {
        val first = "abcdefghijklmnopqrst".toByteArray()
        val second = "abcdefgh".toByteArray()
        val vault = FakeVault(created = true)
        vault.generatePassword = { length -> if (length == 20) first else second }
        val model = unlocked(vault)

        model.search("mail")
        advanceUntilIdle()
        model.openGenerator(false)
        runCurrent()
        assertEquals(GeneratorOptions(), model.ui.value.generator?.options)
        assertNull(model.ui.value.generator?.revealed)
        model.toggleGeneratedReveal()
        assertEquals("abcdefghijklmnopqrst", model.ui.value.generator?.revealed)
        model.openSettings()
        advanceUntilIdle()
        model.openGenerator(false)
        assertNull(model.ui.value.generator?.revealed)
        model.copyGenerated()
        assertEquals(listOf("Password" to "abcdefghijklmnopqrst"), copied)
        assertTrue(model.ui.value.generator?.copied == true)
        advanceUntilIdle()
        assertTrue(model.ui.value.generator?.copied == false)

        model.regenerate { it.copy(length = 8) }
        model.copyGenerated()
        assertEquals(1, copied.size)
        runCurrent()
        assertTrue(first.all { it == 0.toByte() })
        model.copyGenerated()
        assertEquals("Password" to "abcdefgh", copied.last())
        model.closeGenerator()
        assertEquals("mail", model.ui.value.query)
        model.leftForeground()
        assertTrue(second.all { it == 0.toByte() })
        assertNull(model.ui.value.generator)
        assertEquals(Route.UNLOCK, model.ui.value.route)
    }

    @Test
    fun editorGenerationChangesOnlyTheDraftAndOnlyOnUse() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = unlocked(vault)
        model.newLogin()
        val original = model.ui.value.draft

        model.openGenerator(true)
        runCurrent()
        model.closeGenerator()
        assertEquals(original, model.ui.value.draft)
        assertTrue(!model.ui.value.draftDirty)

        model.openGenerator(true)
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
        model.openGenerator(false)
        runCurrent()
        assertTrue(replaced.all { it == 0.toByte() })
        model.toggleGeneratedReveal()
        assertEquals("aaaaaaaa", model.ui.value.generator?.revealed)

        model.closeGenerator()
        model.newLogin()
        vault.generatePassword = {
            model.closeGenerator()
            dismissed
        }
        model.openGenerator(true)
        runCurrent()
        assertTrue(dismissed.all { it == 0.toByte() })
        assertNull(model.ui.value.generator)
        assertEquals("", model.ui.value.draft?.password)

        vault.generatePassword = {
            model.leftForeground()
            locked
        }
        model.openGenerator(true)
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
        const val STEPS = 4
        const val PASSWORD = "correct horse battery"
    }
}
