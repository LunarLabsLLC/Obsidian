package gg.scala.obsidian.android

import gg.scala.obsidian.android.vault.UnacceptedProtection
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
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
    fun anEmptyDeviceStartsOnCreateAndAnExistingVaultOnUnlock() = runTest(dispatcher) {
        val fresh = model(FakeVault(created = false))
        fresh.start()
        advanceUntilIdle()
        assertEquals(Route.CREATE, fresh.ui.value.route)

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
    fun revealTogglesAndCopyGoesThroughTheSensitiveClipboard() = runTest(dispatcher) {
        val model = model(FakeVault(created = true))
        model.start()
        advanceUntilIdle()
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
    fun revealingAgainStartsAFreshDeadline() = runTest(dispatcher) {
        val model = model(FakeVault(created = true))
        model.start()
        advanceUntilIdle()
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
    fun theSystemAuthenticationPromptDoesNotLockMidFlow() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
        model.unlockWithPassword()
        advanceUntilIdle()

        model.systemAuthStarted()
        model.leftForeground()
        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(!vault.locked)

        model.systemAuthFinished()
        model.leftForeground()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(vault.locked)
    }

    @Test
    fun leavingTheForegroundBeforeAVaultExistsReturnsToCreate() = runTest(dispatcher) {
        val vault = FakeVault(created = false)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
        model.password("correct horse battery")
        model.leftForeground()
        assertEquals(Route.CREATE, model.ui.value.route)
        assertEquals("", model.ui.value.password)
    }

    @Test
    fun everyByteArrayHandedToTheCoreIsZeroedAfterUse() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = model(vault)
        model.start()
        advanceUntilIdle()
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
    fun deviceUnlockStaysOffUntilItIsChosen() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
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
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.deviceUnlock(true)
        model.createVault(confirmed = true)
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
        for (confirmed in listOf(true, false)) {
            val vault = FakeVault().also { it.failEnrolWith = UnacceptedProtection() }
            val model = model(vault, biometrics = true)
            model.start()
            advanceUntilIdle()
            model.password(PASSWORD)
            model.repeat(PASSWORD)
            model.deviceUnlock(true)
            model.createVault(confirmed)
            advanceUntilIdle()
            assertEquals(if (confirmed) 1 else 0, vault.enrolledWith.size)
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
        model.turnOnDeviceUnlock(confirmed = true)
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
    fun everyRefusalToTurnOnDeviceUnlockIsShown() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        model.turnOnDeviceUnlock(confirmed = false)
        assertTrue(model.ui.value.error!!.contains("Android did not confirm"))
        assertTrue(vault.enrolledWith.isEmpty())

        val refusals = listOf(
            ObsidianException.WrongCredential() to "That is not the master password",
            DeviceKeyException.Unavailable() to "keystore is unavailable",
            ObsidianException.DeviceKey(DeviceKeyException.Cancelled()) to "did not confirm",
            ObsidianException.DeviceKey(DeviceKeyException.Failed()) to "refused the key",
            UnacceptedProtection() to "Device unlock is not available on this device.",
        )
        for ((refusal, words) in refusals) {
            vault.failEnrolWith = refusal
            model.turnOnDeviceUnlock(confirmed = true)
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
            if (dismissed) model.dismissDeviceUnlockOff()
            model.password(PASSWORD)
            model.unlockWithPassword()
            advanceUntilIdle()
            model.openSettings()
            advanceUntilIdle()
            model.askToChangeDeviceUnlock()
            model.password(PASSWORD)
            model.turnOnDeviceUnlock(confirmed = true)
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
        model.turnOnDeviceUnlock(confirmed = true)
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
            model.password(PASSWORD)
            model.repeat(PASSWORD)
            model.deviceUnlock(true)
            if (beforeEnrolment) {
                vault.during = { model.lock() }
            } else {
                vault.whileEnrolling = { model.lock() }
            }
            model.createVault(confirmed = true)
            advanceUntilIdle()
            assertEquals(if (beforeEnrolment) 0 else 1, vault.enrolledWith.size)
            assertEquals("", model.ui.value.recoveryKey)
            assertStaysLocked(vault, model)
        }
    }

    @Test
    fun aPromptAnsweredAfterALockDoesNothing() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheDeviceUnlockStep(vault)
        model.password(PASSWORD)
        val answered = model.untilLocked(model::turnOnDeviceUnlock)
        model.leftForeground()
        answered(true)
        answered(false)
        advanceUntilIdle()
        assertTrue(vault.enrolledWith.isEmpty())
        assertStaysLocked(vault, model)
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
        model.turnOnDeviceUnlock(confirmed = true)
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

    private fun TestScope.onTheDeviceUnlockStep(vault: FakeVault): VaultViewModel {
        val model = model(vault, biometrics = true)
        model.start()
        advanceUntilIdle()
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
