package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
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

@RunWith(AndroidJUnit4::class)
class RecoveryKeyUnlockTest {
    @get:Rule
    val screenLock = ScreenLock()

    private val directory =
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "recovery-unlock")
    private lateinit var session: VaultSession
    private lateinit var recoveryKey: String

    @Before
    fun freshVault() {
        directory.deleteRecursively()
        directory.mkdirs()
        session = vault("vault.sqlite")
        recoveryKey = session.create(OLD.toByteArray())
    }

    @After
    fun dropVault() {
        session.forgetDeviceKey()
        session.close()
        directory.deleteRecursively()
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
        val foreign = other.create(OLD.toByteArray())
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
        screenLock.authenticate()
        session.setMasterPassword(recoveryKey.toByteArray(), NEW.toByteArray())
        assertTrue(session.deviceKeyEnrolled())
        session.lock()
        screenLock.authenticate()
        session.unlockWithDeviceKey()
        assertFalse(session.isLocked())
        assertOnlyTheNewPasswordAndTheKeyOpenIt()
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

    private fun enrol() {
        screenLock.authenticate()
        session.enrolDeviceKey(OLD.toByteArray())
    }

    private fun vault(name: String) =
        VaultSession(File(directory, name).path, ALIAS, accepts = { true })

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.recovery"
        const val OLD = "correct horse battery staple"
        const val NEW = "another long master password"
    }
}
