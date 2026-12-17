package gg.scala.obsidian.android.vault

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.WrappingKey
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultKey(
    private val alias: String,
    private val authorize: (Cipher) -> Boolean = { false },
) : WrappingKey {
    private val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun exists(): Boolean = keyStore.containsAlias(alias)

    fun outdated(): Boolean = try {
        translate { exists() && !operationBound(stored()) }
    } catch (_: DeviceKeyException) {
        false
    }

    fun usable(): Boolean = try {
        translate { Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, secret()) }
        true
    } catch (refused: DeviceKeyException) {
        refused !is DeviceKeyException.Invalidated
    }

    fun discard() {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    fun create() = translate {
        discard()
        generate()
        Unit
    }

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray = try {
        translate {
            val cipher = authorized { init(Cipher.ENCRYPT_MODE, it) }
            cipher.updateAAD(aad)
            cipher.iv + cipher.doFinal(key)
        }
    } finally {
        key.fill(0)
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray = translate {
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Invalidated()
        val cipher = authorized {
            init(Cipher.DECRYPT_MODE, it, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
        }
        cipher.updateAAD(aad)
        cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
    }

    override fun protectionLevel(): ProtectionLevel = translate {
        when (info().securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> ProtectionLevel.STRONG_BOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> ProtectionLevel.TEE
            else -> ProtectionLevel.SOFTWARE
        }
    }

    private fun authorized(init: Cipher.(SecretKey) -> Unit): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(secret())
            if (!authorize(this)) throw DeviceKeyException.Cancelled()
        }

    private fun info(secret: SecretKey = stored()): KeyInfo =
        SecretKeyFactory.getInstance(secret.algorithm, PROVIDER)
            .getKeySpec(secret, KeyInfo::class.java) as KeyInfo

    private fun operationBound(secret: SecretKey): Boolean = info(secret).run {
        isUserAuthenticationRequired && userAuthenticationValidityDurationSeconds <= 0
    }

    private fun secret(): SecretKey =
        stored().takeIf(::operationBound) ?: throw DeviceKeyException.Invalidated()

    private fun stored(): SecretKey =
        keyStore.getKey(alias, null) as? SecretKey ?: throw DeviceKeyException.Invalidated()

    private fun generate(): SecretKey = try {
        generate(strongBox = true)
    } catch (refused: StrongBoxUnavailableException) {
        generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_BITS)
            .setIsStrongBoxBacked(strongBox)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    private inline fun <T> translate(run: () -> T): T = try {
        run()
    } catch (needsAuthentication: UserNotAuthenticatedException) {
        throw DeviceKeyException.Cancelled()
    } catch (invalidated: KeyPermanentlyInvalidatedException) {
        throw DeviceKeyException.Invalidated()
    } catch (tag: AEADBadTagException) {
        throw DeviceKeyException.Invalidated()
    } catch (unavailable: ProviderException) {
        throw DeviceKeyException.Unavailable()
    } catch (failed: GeneralSecurityException) {
        throw DeviceKeyException.Failed()
    }

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_BITS = 256
        private const val IV_LEN = 12
        private const val TAG_BITS = 128
    }
}
