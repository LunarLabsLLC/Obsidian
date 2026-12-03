package gg.scala.obsidian.spike.vault

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.WrappingKey
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-12-03
 */
class KeystoreKey(private val alias: String) : WrappingKey {
    private val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    var strongBoxRefused: String? = null
        private set

    private val secret: SecretKey by lazy {
        keyStore.getKey(alias, null) as? SecretKey ?: generate()
    }

    private fun generate(): SecretKey = try {
        generate(strongBox = true)
    } catch (refused: StrongBoxUnavailableException) {
        strongBoxRefused = refused.javaClass.simpleName
        generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    fun info(): KeyInfo =
        SecretKeyFactory.getInstance(secret.algorithm, PROVIDER).getKeySpec(secret, KeyInfo::class.java) as KeyInfo

    fun attestationChain(): List<X509Certificate> {
        val attestAlias = "$alias.attest"
        val spec = KeyGenParameterSpec.Builder(attestAlias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge("obsidian-s2".toByteArray())
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
            initialize(spec)
            generateKeyPair()
        }
        return try {
            keyStore.getCertificateChain(attestAlias).map { it as X509Certificate }
        } finally {
            keyStore.deleteEntry(attestAlias)
        }
    }

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secret)
        cipher.updateAAD(aad)
        try {
            return cipher.iv + cipher.doFinal(key)
        } finally {
            key.fill(0)
        }
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray {
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Failed()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
        cipher.updateAAD(aad)
        try {
            return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
        } catch (error: AEADBadTagException) {
            throw DeviceKeyException.Invalidated()
        }
    }

    override fun protectionLevel(): ProtectionLevel = when (info().securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> ProtectionLevel.STRONG_BOX
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> ProtectionLevel.TEE
        else -> ProtectionLevel.SOFTWARE
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LEN = 12
        const val TAG_BITS = 128
    }
}
