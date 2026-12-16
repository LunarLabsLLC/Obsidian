package gg.scala.obsidian.android.vault

import android.security.keystore.KeyGenParameterSpec
import android.os.SystemClock
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.ffi.DeviceKeyException
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.security.InvalidKeyException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

@RunWith(AndroidJUnit4::class)
class VaultKeyTest {
    @get:Rule
    val screenLock = ScreenLock()

    private val key = VaultKey(ALIAS)

    @After
    fun discardKey() = key.discard()

    @Test
    fun withoutASecureLockScreenNoKeyIsCreated() {
        screenLock.remove()
        assertThrows(DeviceKeyException::class.java) { key.create() }
        assertFalse(key.exists())
    }

    @Test
    fun aNewKeyNeedsAPromptForEveryOperation() {
        key.create()
        assertNotNull(key.protectionLevel())
        assertTrue(key.usable())
        assertFalse(key.outdated())

        screenLock.authenticate()
        assertThrows(DeviceKeyException.Cancelled::class.java) { key.wrap(AAD, secret()) }
        val unprompted = VaultKey(ALIAS) { true }
        val refused = assertThrows(DeviceKeyException::class.java) { unprompted.wrap(AAD, secret()) }
        assertFalse("$refused", refused is DeviceKeyException.Invalidated)
        assertTrue(key.usable())
    }

    @Test
    fun aKeyFromTheTimeBoundPolicyIsRefusedEvenRightAfterTheScreenLock() {
        timeBoundKey(ALIAS)
        assertTrue(key.exists())
        assertTrue(key.outdated())
        assertFalse(key.usable())

        screenLock.authenticate()
        assertThrows(DeviceKeyException.Invalidated::class.java) {
            VaultKey(ALIAS) { true }.wrap(AAD, secret())
        }
    }

    @Test
    fun theKeyCannotBeUsedWhileTheDeviceIsLocked() {
        key.create()
        begin()
        screenLock.lockDevice()
        val refused = refusedWithin(LOCK_MILLIS)
        screenLock.unlockDevice()
        assertTrue("Keystore still allowed the key while the device was locked", refused)
        begin()
    }

    private fun refusedWithin(millis: Long): Boolean {
        val deadline = SystemClock.uptimeMillis() + millis
        while (SystemClock.uptimeMillis() < deadline) {
            try {
                begin()
            } catch (_: InvalidKeyException) {
                return true
            }
            SystemClock.sleep(POLL_MILLIS)
        }
        return false
    }

    private fun begin() = Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, stored())

    private fun stored(): SecretKey =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(ALIAS, null) as SecretKey

    private fun secret() = ByteArray(32) { 7 }

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.device"
        const val LOCK_MILLIS = 10_000L
        const val POLL_MILLIS = 500L
        val AAD = "obsidian".toByteArray()
    }
}

fun timeBoundKey(alias: String): SecretKey =
    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
        init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    30,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                .build(),
        )
        generateKey()
    }
