package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.ProtectionLevel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class DeviceUnlockTest {
    @get:Rule
    val screenLock = ScreenLock()

    private val directory =
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "device-unlock")
    private lateinit var session: VaultSession

    @Before
    fun freshVault() {
        directory.deleteRecursively()
        directory.mkdirs()
        session = VaultSession(path(), ALIAS, accepts = { true })
        session.create(password())
        session.confirmRecoveryKey()
    }

    @After
    fun dropVault() {
        session.forgetDeviceKey()
        session.close()
        directory.deleteRecursively()
    }

    @Test
    fun aVaultEnrolledWithItsPasswordOpensWithTheDeviceKey() {
        assertFalse(session.deviceKeyEnrolled())
        assertNull(session.deviceProtection())
        enrol()
        assertTrue(session.deviceKeyEnrolled())
        assertEquals(VaultKey(ALIAS).protectionLevel(), session.deviceProtection())

        session.lock()
        assertTrue(session.isLocked())
        screenLock.authenticate()
        session.unlockWithDeviceKey()
        assertFalse(session.isLocked())
        assertTrue(session.items(null).isEmpty())

        session.lock()
        session.unlockWithPassword(password())
        assertFalse(session.isLocked())
    }

    @Test
    fun aWrongPasswordEnrolsNothing() {
        screenLock.authenticate()
        try {
            session.enrolDeviceKey("not the master password".toByteArray())
            fail("a wrong password enrolled the device key")
        } catch (refused: ObsidianException.WrongCredential) {
            assertFalse(session.deviceKeyEnrolled())
            assertFalse(VaultKey(ALIAS).exists())
        }
    }

    @Test
    fun theShippedPolicyTakesAHardwareKeyAndRefusesASoftwareOne() {
        session.close()
        session = VaultSession(path(), ALIAS)
        session.unlockWithPassword(password())
        val measured = VaultKey("$ALIAS.measured").run {
            create()
            protectionLevel().also { discard() }
        }
        screenLock.authenticate()
        if (measured == ProtectionLevel.SOFTWARE) {
            try {
                session.enrolDeviceKey(password())
                fail("a key the keystore reports as software was enrolled")
            } catch (refused: UnacceptedProtection) {
                assertFalse(session.deviceKeyEnrolled())
                assertFalse(session.deviceKeyLost())
                assertFalse(VaultKey(ALIAS).exists())
            }
        } else {
            session.enrolDeviceKey(password())
            assertTrue(session.deviceKeyEnrolled())
        }
    }

    @Test
    fun aChangedPinKeepsTheDeviceKey() {
        enrol()
        session.lock()
        screenLock.change("4321")
        assertTrue(session.deviceKeyEnrolled())
        screenLock.authenticate()
        session.unlockWithDeviceKey()
        assertFalse(session.isLocked())
    }

    @Test
    fun aRemovedScreenLockDropsTheKeyAndThePasswordTakesOver() {
        enrol()
        session.lock()
        screenLock.remove()
        assertFalse(session.deviceKeyEnrolled())
        assertTrue(session.deviceKeyLost())

        screenLock.set()
        screenLock.authenticate()
        assertFalse(session.deviceKeyEnrolled())
        try {
            session.unlockWithDeviceKey()
            fail("the device key survived the screen lock it was bound to")
        } catch (refused: ObsidianException.DeviceKey) {
            assertTrue("$refused", refused.reason is DeviceKeyException.Invalidated)
        }
        session.unlockWithPassword(password())
        assertFalse(session.isLocked())
        assertFalse(session.deviceKeyLost())

        enrol()
        session.lock()
        screenLock.authenticate()
        session.unlockWithDeviceKey()
        assertFalse(session.isLocked())
    }

    @Test
    fun turningItOffNeedsThePasswordAndDropsTheKey() {
        enrol()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.removeDeviceKey("not the master password".toByteArray())
        }
        assertTrue(session.deviceKeyEnrolled())

        session.removeDeviceKey(password())
        assertFalse(session.deviceKeyEnrolled())
        assertFalse(session.deviceKeyLost())
        assertFalse(VaultKey(ALIAS).exists())
        session.lock()
        session.unlockWithPassword(password())
        assertFalse(session.isLocked())
    }

    private fun enrol() {
        screenLock.authenticate()
        session.enrolDeviceKey(password())
    }

    private fun path() = File(directory, "vault.sqlite").path

    private fun password() = "correct horse battery staple".toByteArray()

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.unlock"
    }
}
