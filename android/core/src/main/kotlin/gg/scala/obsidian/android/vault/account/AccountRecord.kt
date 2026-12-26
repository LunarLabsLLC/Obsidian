package gg.scala.obsidian.android.vault.account

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ObsidianException
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.Base64
import java.util.Properties
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-12-25
 */
class AccountRecord(vaultPath: String, private val keyAlias: String) {
    private val file = AtomicFile(File("$vaultPath.account"))
    private val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun read(): AccountEntry? {
        val stored = Properties()
        try {
            file.openRead().use(stored::load)
        } catch (_: IOException) {
            return null
        } catch (_: IllegalArgumentException) {
            return null
        }
        return AccountEntry(
            account = stored.getProperty(ACCOUNT) ?: return null,
            server = stored.getProperty(SERVER),
            synced = stored.getProperty(SYNCED).toBoolean(),
            sealedKey = stored.getProperty(SECRET_KEY) ?: return null,
        )
    }

    fun write(account: String, server: String?, secretKey: ByteArray): Unit = guarded {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, newKey()) }
        cipher.updateAAD(account.toByteArray())
        val sealed = cipher.iv + cipher.doFinal(secretKey)
        save(AccountEntry(account, server, synced = false, Base64.getEncoder().encodeToString(sealed)))
    }

    fun markSynced(entry: AccountEntry, server: String): Unit =
        guarded { save(entry.copy(server = server, synced = true)) }

    fun secretKey(entry: AccountEntry): ByteArray = guarded({ SecretKeyLost() }) {
        val sealed = Base64.getDecoder().decode(entry.sealedKey)
        if (sealed.size <= IV_LEN) throw GeneralSecurityException()
        val key = keyStore.getKey(keyAlias, null) ?: throw GeneralSecurityException()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 0, IV_LEN))
        cipher.updateAAD(entry.account.toByteArray())
        cipher.doFinal(sealed, IV_LEN, sealed.size - IV_LEN)
    }

    fun clear() {
        file.delete()
        if (keyStore.containsAlias(keyAlias)) keyStore.deleteEntry(keyAlias)
    }

    private fun save(entry: AccountEntry) {
        val stored = Properties().apply {
            setProperty(ACCOUNT, entry.account)
            entry.server?.let { setProperty(SERVER, it) }
            setProperty(SYNCED, entry.synced.toString())
            setProperty(SECRET_KEY, entry.sealedKey)
        }
        val output = file.startWrite()
        try {
            stored.store(output, null)
            file.finishWrite(output)
        } catch (failed: IOException) {
            file.failWrite(output)
            throw failed
        }
    }

    private fun newKey(): SecretKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
        init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                .build(),
        )
        generateKey()
    }

    private inline fun <T> guarded(unreadable: () -> Exception = { unavailable() }, step: () -> T): T = try {
        step()
    } catch (_: GeneralSecurityException) {
        throw unreadable()
    } catch (_: ProviderException) {
        throw unavailable()
    } catch (_: IllegalArgumentException) {
        throw unreadable()
    } catch (_: IOException) {
        throw ObsidianException.Storage()
    }

    private fun unavailable() = ObsidianException.DeviceKey(DeviceKeyException.Unavailable())

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_BITS = 256
        const val IV_LEN = 12
        const val TAG_BITS = 128
        const val ACCOUNT = "account"
        const val SERVER = "server"
        const val SYNCED = "synced"
        const val SECRET_KEY = "secretKey"
    }
}
