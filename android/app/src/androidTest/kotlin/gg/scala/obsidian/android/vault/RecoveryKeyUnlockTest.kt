package gg.scala.obsidian.android.vault

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.KeyPrompt
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.ui.obsidianActivityIntent
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class RecoveryKeyUnlockTest {
    @get:Rule
    val screenLock = ScreenLock()

    private val directory =
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "recovery-unlock")
    private lateinit var session: VaultSession
    private lateinit var recoveryKey: String
    private lateinit var host: ActivityScenario<ObsidianActivity>
    private val prompts = AtomicInteger()
    private var refusedPrompt = 0

    @Before
    fun freshVault() {
        host = ActivityScenario.launch(obsidianActivityIntent())
        directory.deleteRecursively()
        directory.mkdirs()
        session = vault("vault.sqlite")
        recoveryKey = session.createLocal(File(directory, "vault.sqlite"), OLD.toByteArray())
    }

    @After
    fun dropVault() {
        session.forgetDeviceKey()
        session.close()
        directory.deleteRecursively()
        host.close()
    }

    @Test
    fun anUnconfirmedKeyOpensTheVaultAndCountsAsSaved() {
        assertTrue(session.hasRecoveryKey())
        assertEquals(recoveryKey, session.pendingRecoveryKey())
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        assertFalse(session.isLocked())
        assertEquals("", session.pendingRecoveryKey())
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        assertFalse(session.isLocked())
    }

    @Test
    fun aMistypedKeyAndAnotherVaultsKeyAreToldApart() {
        session.lock()
        val typo = if (recoveryKey.first() == '0') "1" else "0"
        assertThrows(ObsidianException.RecoveryKeyMistyped::class.java) {
            session.unlockWithRecoveryKey((typo + recoveryKey.drop(1)).toByteArray())
        }
        val other = vault("other.sqlite")
        val foreign = other.createLocal(File(directory, "other.sqlite"), OLD.toByteArray())
        other.close()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.unlockWithRecoveryKey(foreign.toByteArray())
        }
        assertTrue(session.isLocked())
    }

    @Test
    fun aNewPasswordReplacesTheOldOneAndKeepsTheRecoveryKey() {
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray())
        assertOnlyTheNewPasswordAndTheKeyOpenIt()
    }

    @Test
    fun aWorkingDeviceKeyStaysOnWhenThePasswordIsReplaced() {
        enrol()
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        val asked = prompts.get()
        screenLock.confirm { session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray()) }
        assertEquals(NEW_PASSWORD_PROMPTS, prompts.get() - asked)
        assertTrue(session.deviceKeyEnrolled())
        session.lock()
        screenLock.confirm { session.unlockWithDeviceKey() }
        assertFalse(session.isLocked())
        assertOnlyTheNewPasswordAndTheKeyOpenIt()
    }

    @Test
    fun aRefusedLaterPromptKeepsTheOldPasswordAndTheDeviceKey() {
        enrol()
        for (refused in 2..NEW_PASSWORD_PROMPTS) {
            session.lock()
            session.unlockWithRecoveryKey(recoveryKey.toByteArray())
            refusedPrompt = prompts.get() + refused
            val failure = assertThrows(ObsidianException::class.java) {
                screenLock.confirm { session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray()) }
            }
            refusedPrompt = 0
            if (refused == 2) {
                val reason = (failure as? ObsidianException.DeviceKey)?.reason
                assertTrue("$failure", reason is DeviceKeyException.Cancelled)
            }
            assertTrue(session.deviceKeyEnrolled())
            session.lock()
            assertThrows(ObsidianException.WrongCredential::class.java) {
                session.unlockWithPassword(NEW.toByteArray())
            }
            session.unlockWithPassword(OLD.toByteArray())
            session.lock()
            screenLock.confirm { session.unlockWithDeviceKey() }
            assertFalse(session.isLocked())
        }
    }

    @Test
    fun aLostDeviceKeyDoesNotStopANewPassword() {
        enrol()
        session.lock()
        screenLock.remove()
        assertTrue(session.deviceKeyLost())
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        assertFalse(session.deviceKeyLost())
        session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray())
        assertFalse(session.deviceKeyEnrolled())
        assertOnlyTheNewPasswordAndTheKeyOpenIt()
    }

    @Test
    fun aDeviceKeyLostOnTheNewPasswordStepDoesNotStopTheSave() {
        enrol()
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        screenLock.remove()
        assertTrue(session.deviceKeyLost())
        session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray())
        assertFalse(session.deviceKeyLost())
        assertOnlyTheNewPasswordAndTheKeyOpenIt()
    }

    private fun assertOnlyTheNewPasswordAndTheKeyOpenIt() {
        session.lock()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.unlockWithPassword(OLD.toByteArray())
        }
        session.unlockWithPassword(NEW.toByteArray())
        assertTrue(session.items(null).isEmpty())
        session.lock()
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        assertTrue(session.items(null).isEmpty())
    }

    private fun enrol() = screenLock.confirm { session.enrolDeviceKey(OLD.toByteArray()) }

    private fun vault(name: String) =
        VaultSession(File(directory, name).path, ALIAS, accepts = { true }) { cipher ->
            prompts.incrementAndGet() != refusedPrompt && KeyPrompt(cipher)
        }

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.recovery"
        const val OLD = "correct horse battery staple"
        const val NEW = "another long master password"
        const val NEW_PASSWORD_PROMPTS = 3
    }
}
