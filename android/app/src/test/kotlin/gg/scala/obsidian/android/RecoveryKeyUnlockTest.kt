package gg.scala.obsidian.android

import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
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
class RecoveryKeyUnlockTest {
    private val dispatcher = StandardTestDispatcher()

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun onlyAVaultWithARecoveryKeyOffersIt() = runTest(dispatcher) {
        for (recoverable in listOf(true, false)) {
            val vault = FakeVault(created = true).also { it.recoverable = recoverable }
            val model = started(vault)
            assertEquals(recoverable, model.ui.value.recoveryOffered)
            vault.failUnlockWith = ObsidianException.WrongCredential()
            model.password(PASSWORD)
            model.unlockWithPassword()
            advanceUntilIdle()
            assertEquals(recoverable, model.ui.value.error!!.endsWith("use your Recovery Key."))
        }
    }

    @Test
    fun goingBackToThePasswordKeepsTheTypedKeyAndLeavingTheAppDropsIt() = runTest(dispatcher) {
        val model = started(FakeVault(created = true))
        model.useRecoveryKey()
        assertEquals(Route.RECOVERY_UNLOCK, model.ui.value.route)
        model.recoveryKey("abcd-ef")
        model.useMasterPassword()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("ABCDEF", model.ui.value.recoveryKey)
        model.leftForeground()
        assertEquals("", model.ui.value.recoveryKey)
    }

    @Test
    fun eachRefusedKeySaysWhyAndKeepsWhatWasTyped() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = started(vault)
        model.useRecoveryKey()
        model.recoveryKey(KEY)
        for ((refusal, words, field) in listOf(
            Triple(ObsidianException.RecoveryKeyMistyped(), "mistyped character", Field.RECOVERY_KEY),
            Triple(ObsidianException.InvalidInput(), "mistyped character", Field.RECOVERY_KEY),
            Triple(ObsidianException.WrongCredential(), "does not open this vault", Field.RECOVERY_KEY),
            Triple(ObsidianException.Storage(), "could not open this vault", null),
        )) {
            vault.failUnlockWith = refusal
            model.unlockWithRecoveryKey()
            advanceUntilIdle()
            assertEquals(Route.RECOVERY_UNLOCK, model.ui.value.route)
            assertTrue(model.ui.value.error!!.contains(words), "$refusal: ${model.ui.value.error}")
            assertEquals(field, model.ui.value.errorField)
            assertEquals(KEY, model.ui.value.recoveryKey)
            assertWiped(vault)
        }
        model.recoveryKey(KEY.dropLast(1))
        assertNull(model.ui.value.error)
    }

    @Test
    fun theKeyOpensTheVaultAndSavesANewMasterPassword() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheNewPasswordStep(vault)
        assertEquals("", model.ui.value.recoveryKey)
        assertTrue(vault.handed.single().any { it != 0.toByte() })

        model.password(PASSWORD)
        model.repeat("$PASSWORD ")
        model.setNewPassword()
        assertEquals(Field.REPEAT, model.ui.value.errorField)
        assertNull(vault.masterPassword)

        model.repeat(PASSWORD)
        model.setNewPassword()
        advanceUntilIdle()
        assertEquals(PASSWORD, vault.masterPassword)
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("Master password changed", model.ui.value.notice)
        assertEquals("", model.ui.value.password + model.ui.value.repeat)
        assertWiped(vault)
    }

    @Test
    fun aFairNewPasswordIsRefused() = runTest(dispatcher) {
        val vault = FakeVault(created = true, strength = PasswordStrength.FAIR)
        val model = onTheNewPasswordStep(vault)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.setNewPassword()
        advanceUntilIdle()
        assertTrue(model.ui.value.error!!.contains("rated Fair"))
        assertNull(vault.masterPassword)
    }

    @Test
    fun skippingOpensTheListAndDropsTheKey() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheNewPasswordStep(vault)
        model.password(PASSWORD)
        model.skipNewPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals("", model.ui.value.password)
        assertNull(model.ui.value.notice)
        assertNull(vault.masterPassword)
        assertWiped(vault)
    }

    @Test
    fun aFailedSaveKeepsThePasswordsAndCanBeTriedAgain() = runTest(dispatcher) {
        val vault = FakeVault(created = true).also { it.enrolled = true }
        val model = onTheNewPasswordStep(vault)
        assertEquals(ProtectionLevel.TEE, model.ui.value.protection)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.setNewPassword(confirmed = false)
        assertTrue(model.ui.value.error!!.contains("Confirm with your fingerprint"))
        for ((refusal, words) in listOf(
            ObsidianException.DeviceKey(DeviceKeyException.Cancelled()) to "Confirm with your fingerprint",
            ObsidianException.DeviceKey(DeviceKeyException.Failed()) to "not changed. Try again.",
            ObsidianException.Storage() to "not changed. Try again.",
        )) {
            vault.failPasswordWith = refusal
            model.setNewPassword()
            advanceUntilIdle()
            assertEquals(Route.NEW_PASSWORD, model.ui.value.route)
            assertTrue(model.ui.value.error!!.contains(words), "$refusal: ${model.ui.value.error}")
            assertNull(model.ui.value.errorField)
            assertEquals(PASSWORD, model.ui.value.password)
        }
        vault.failPasswordWith = null
        model.setNewPassword()
        advanceUntilIdle()
        assertEquals(PASSWORD, vault.masterPassword)
        assertWiped(vault)
    }

    @Test
    fun lockingOrClosingOnTheNewPasswordStepWipesTheKey() = runTest(dispatcher) {
        for (leave in listOf(VaultViewModel::leftForeground, VaultViewModel::onCleared)) {
            val vault = FakeVault(created = true)
            val model = onTheNewPasswordStep(vault)
            leave(model)
            assertWiped(vault)
        }
    }

    @Test
    fun aLockWhileTheKeyOpensTheVaultLeavesItLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = started(vault)
        model.useRecoveryKey()
        model.recoveryKey(KEY)
        vault.during = { model.lock() }
        model.unlockWithRecoveryKey()
        advanceUntilIdle()
        assertStaysLocked(vault, model)
    }

    @Test
    fun aLockWhileTheNewPasswordIsSavedLeavesTheVaultLocked() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheNewPasswordStep(vault)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        vault.during = { model.lock() }
        model.setNewPassword()
        advanceUntilIdle()
        assertNull(vault.masterPassword)
        assertStaysLocked(vault, model)
    }

    @Test
    fun aSaveTheLockLeftBehindKeepsTheKeyOfANewerUnlock() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = onTheNewPasswordStep(vault)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        vault.during = {
            model.lock()
            model.useRecoveryKey()
            model.recoveryKey(KEY)
            model.unlockWithRecoveryKey()
            testScheduler.runCurrent()
        }
        model.setNewPassword()
        advanceUntilIdle()
        assertEquals(Route.NEW_PASSWORD, model.ui.value.route)
        assertTrue(!vault.locked)

        model.password("$PASSWORD staple")
        model.repeat("$PASSWORD staple")
        model.setNewPassword()
        advanceUntilIdle()
        assertEquals("$PASSWORD staple", vault.masterPassword)
        assertWiped(vault)
    }

    private fun TestScope.started(vault: FakeVault): VaultViewModel {
        val model = VaultViewModel(
            session = vault,
            biometricsReady = { true },
            copyToClipboard = { _, _ -> },
            worker = dispatcher,
        )
        model.start()
        advanceUntilIdle()
        model.startCreate()
        return model
    }

    private fun TestScope.onTheNewPasswordStep(vault: FakeVault): VaultViewModel {
        val model = started(vault)
        model.useRecoveryKey()
        model.recoveryKey(KEY)
        model.unlockWithRecoveryKey()
        advanceUntilIdle()
        assertEquals(Route.NEW_PASSWORD, model.ui.value.route)
        assertTrue(!vault.locked)
        return model
    }

    private fun assertWiped(vault: FakeVault) =
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })

    private fun assertStaysLocked(vault: FakeVault, model: VaultViewModel) {
        assertTrue(vault.locked)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey + model.ui.value.password)
        assertNull(model.ui.value.error)
        assertNull(model.ui.value.notice)
        assertTrue(!model.ui.value.busy)
        assertWiped(vault)
    }

    private companion object {
        const val PASSWORD = "correct horse battery"
        val KEY = "ABCD".repeat(14)
    }
}
