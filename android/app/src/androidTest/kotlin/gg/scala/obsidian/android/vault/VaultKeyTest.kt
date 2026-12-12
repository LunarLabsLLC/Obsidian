package gg.scala.obsidian.android.vault

import android.app.KeyguardManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ProtectionLevel
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VaultKeyTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val secureLockScreen =
        context.getSystemService(KeyguardManager::class.java).isDeviceSecure
    private val key = VaultKey("gg.scala.obsidian.test.device")

    @After
    fun discardKey() = key.discard()

    @Test
    fun withoutASecureLockScreenNoKeyIsCreated() {
        assumeFalse(secureLockScreen)
        try {
            key.create()
            throw AssertionError("an authentication-bound key was created without a lock screen")
        } catch (refused: DeviceKeyException) {
            assertFalse(key.exists())
        }
    }

    @Test
    fun aWrappingKeyStopsWrappingWhenItsAuthenticationWindowRunsOut() {
        assumeTrue(secureLockScreen)
        key.create()
        assertTrue(key.exists())
        val level: ProtectionLevel = key.protectionLevel()
        assertNotNull(level)
        Thread.sleep((VaultKey.AUTHENTICATION_VALID_SECONDS + 5) * 1_000L)
        try {
            key.wrap("obsidian".toByteArray(), ByteArray(32) { 7 })
            throw AssertionError("the key wrapped after its authentication window ran out")
        } catch (cancelled: DeviceKeyException.Cancelled) {
            assertTrue(key.exists())
        }
    }
}
