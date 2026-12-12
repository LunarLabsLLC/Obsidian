package gg.scala.obsidian.android.vault

import android.content.Context
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.DeviceKey
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.NewProtection
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.PasswordProfile
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.passwordStrength
import java.io.File

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultSession(path: String, keyAlias: String) : Vault {
    private val store = ObsidianStore(path)
    private val key = VaultKey(keyAlias)

    override fun exists(): Boolean = store.exists()

    override fun isLocked(): Boolean = store.isLocked()

    override fun deviceKeyEnrolled(): Boolean = exists() && store.unlockMethods().deviceKey && key.exists()

    override fun strength(password: ByteArray): PasswordStrength = passwordStrength(password)

    override fun create(password: ByteArray): String {
        store.createWithPendingRecoveryKey(
            NewProtection.Password(password, PasswordProfile.STANDARD),
        )
        return pendingRecoveryKey()
    }

    override fun pendingRecoveryKey(): String = store.pendingNewRecoveryKey()?.grouped().orEmpty()

    override fun confirmRecoveryKey() = store.finishNewRecoveryKey(true)

    override fun unlockWithPassword(password: ByteArray) = store.unlock(Credential.Password(password))

    override fun unlockWithDeviceKey() = store.unlock(Credential.Device(DeviceKey.Wrapping(key)))

    override fun enrolDeviceKey(): ProtectionLevel {
        key.create()
        store.enrolDevice(DeviceKey.Wrapping(key), null, null)
        return store.deviceProtection() ?: ProtectionLevel.SOFTWARE
    }

    override fun forgetDeviceKey() = key.discard()

    override fun lock() = store.lock()

    override fun close() = store.close()

    override fun personalVault(): String = store.vaults().first { it.personal }.id

    override fun items(query: String?): List<ItemSummary> = store.items(query?.takeIf(String::isNotBlank))

    override fun item(vaultId: String, itemId: String): ItemView = store.item(vaultId, itemId)

    override fun reveal(vaultId: String, itemId: String, field: String): ByteArray =
        store.revealField(vaultId, itemId, field)

    override fun saveLogin(input: LoginInput): String = store.saveLogin(input)

    companion object {
        const val VAULT_FILE = "vault.sqlite"
        const val KEY_ALIAS = "gg.scala.obsidian.device"

        fun open(context: Context): VaultSession =
            VaultSession(File(context.filesDir, VAULT_FILE).path, KEY_ALIAS)
    }
}
