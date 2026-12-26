package gg.scala.obsidian.android.vault

import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.KeyPrompt
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.ui.obsidianActivityIntent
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
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher

@RunWith(AndroidJUnit4::class)
class DeviceUnlockTest {
    @get:Rule
    val screenLock = ScreenLock()

    private val directory =
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "device-unlock")
    private lateinit var session: VaultSession
    private lateinit var host: ActivityScenario<ObsidianActivity>
    private val prompts = AtomicInteger()
    private var unprompted = false

    @Before
    fun freshVault() {
        host = ActivityScenario.launch(obsidianActivityIntent())
        directory.deleteRecursively()
        directory.mkdirs()
        session = session()
        session.createLocal(File(path()), password())
        session.confirmRecoveryKey()
    }

    @After
    fun dropVault() {
        session.forgetDeviceKey()
        session.close()
        directory.deleteRecursively()
        host.close()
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
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
        assertFalse(session.isLocked())
        assertTrue(session.items(null).isEmpty())

        session.lock()
        session.unlockWithPassword(password())
        assertFalse(session.isLocked())
    }

    @Test
    fun anAccountVaultIsEnrolledWithItsPasswordAloneBeforeItsFirstSync() {
        session.close()
        directory.deleteRecursively()
        directory.mkdirs()
        session = session()
        session.createAccount(password(), "https://vault.example.com")
        session.confirmRecoveryKey()
        enrol()
        session.lock()
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
        assertFalse(session.isLocked())
    }

    @Test
    fun aScreenLockCheckWithoutThePromptDoesNotOpenTheVault() {
        enrol()
        session.lock()
        screenLock.authenticate()
        unprompted = true
        try {
            session.unlockWithDeviceKey()
            fail("the device key opened the vault without a prompt for that operation")
        } catch (refused: ObsidianException.DeviceKey) {
            assertFalse("$refused", refused.reason is DeviceKeyException.Invalidated)
        }
        assertTrue(session.isLocked())
        assertTrue(session.deviceKeyEnrolled())
    }

    @Test
    fun aCancelledPromptKeepsTheVaultLockedAndTheKeyEnrolled() {
        enrol()
        session.lock()
        val asked = prompts.get()
        val refused = assertThrows(ObsidianException.DeviceKey::class.java) {
            screenLock.confirmWith({ screenLock.shell("input keyevent KEYCODE_BACK") }) {
                session.unlockWithDeviceKey()
            }
        }
        assertTrue("$refused", refused.reason is DeviceKeyException.Cancelled)
        assertEquals(asked + 1, prompts.get())
        assertTrue(session.isLocked())
        assertTrue(session.deviceKeyEnrolled())
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
    }

    @Test
    fun leavingTheAppCancelsTheShowingPromptAndReleasesTheUnlock() {
        enrol()
        session.lock()
        val unlock = FutureTask { session.unlockWithDeviceKey() }.also { Thread(it).start() }
        screenLock.awaitPrompt()
        host.moveToState(Lifecycle.State.CREATED)
        val refused = assertThrows(ExecutionException::class.java) {
            unlock.get(RELEASE_SECONDS, TimeUnit.SECONDS)
        }.cause
        val reason = (refused as? ObsidianException.DeviceKey)?.reason
        assertTrue("$refused", reason is DeviceKeyException.Cancelled)
        assertTrue(session.isLocked())
        assertTrue(session.deviceKeyEnrolled())
    }

    @Test
    fun aKeyFromTheTimeBoundPolicyIsRefusedAndThePasswordDropsIt() {
        enrol()
        session.lock()
        VaultKey(ALIAS).discard()
        timeBoundKey(ALIAS)
        assertTrue(session.deviceKeyOutdated())
        assertTrue(session.deviceKeyLost())
        assertFalse(session.deviceKeyEnrolled())

        screenLock.authenticate()
        val asked = prompts.get()
        val refused = assertThrows(ObsidianException.DeviceKey::class.java) {
            session.unlockWithDeviceKey()
        }
        assertTrue("$refused", refused.reason is DeviceKeyException.Invalidated)
        assertEquals(asked, prompts.get())

        session.unlockWithPassword(password())
        assertFalse(session.deviceKeyLost())
        assertFalse(session.deviceKeyOutdated())
        assertFalse(VaultKey(ALIAS).exists())

        enrol()
        session.lock()
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
        assertFalse(session.isLocked())
    }

    @Test
    fun aWrongPasswordEnrolsNothing() {
        try {
            screenLock.confirm { session.enrolDeviceKey("not the master password".toByteArray()) }
            fail("a wrong password enrolled the device key")
        } catch (refused: ObsidianException.WrongCredential) {
            assertFalse(session.deviceKeyEnrolled())
            assertFalse(VaultKey(ALIAS).exists())
        }
    }

    @Test
    fun theShippedPolicyTakesAHardwareKeyAndRefusesASoftwareOne() {
        session.close()
        session = VaultSession(path(), ALIAS, authorize = ::authorize)
        session.unlockWithPassword(password())
        val measured = VaultKey("$ALIAS.measured").run {
            create()
            protectionLevel().also { discard() }
        }
        if (measured == ProtectionLevel.SOFTWARE) {
            try {
                screenLock.confirm { session.enrolDeviceKey(password()) }
                fail("a key the keystore reports as software was enrolled")
            } catch (refused: UnacceptedProtection) {
                assertFalse(session.deviceKeyEnrolled())
                assertFalse(session.deviceKeyLost())
                assertFalse(VaultKey(ALIAS).exists())
            }
        } else {
            screenLock.confirm { session.enrolDeviceKey(password()) }
            assertTrue(session.deviceKeyEnrolled())
        }
    }

    @Test
    fun aChangedPinKeepsTheDeviceKey() {
        enrol()
        session.lock()
        screenLock.change("4321")
        assertTrue(session.deviceKeyEnrolled())
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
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
        assertEquals(1, prompted { session.unlockWithDeviceKey() })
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
        assertEquals(ENROL_PROMPTS, prompted { session.enrolDeviceKey(password()) })
    }

    private fun prompted(step: () -> Unit): Int {
        val before = prompts.get()
        screenLock.confirm(step)
        return prompts.get() - before
    }

    private fun authorize(cipher: Cipher): Boolean {
        prompts.incrementAndGet()
        return unprompted || KeyPrompt(cipher)
    }

    private fun session() = VaultSession(path(), ALIAS, accepts = { true }, authorize = ::authorize)

    private fun path() = File(directory, "vault.sqlite").path

    private fun password() = "correct horse battery staple".toByteArray()

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.unlock"
        const val ENROL_PROMPTS = 2
        const val RELEASE_SECONDS = 10L
    }
}
