package gg.scala.obsidian.android.vault

import android.content.Context
import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.AccountDeletionStatusView
import gg.scala.obsidian.ffi.AccountSignUpResult
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.DeviceKey
import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.EmergencyRequestView
import gg.scala.obsidian.ffi.FlaggedItemView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.NewProtection
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.PasswordProfile
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.RecoveryClaimView
import gg.scala.obsidian.ffi.RestorePreview
import gg.scala.obsidian.ffi.RestoreSummary
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityReportWithBreachView
import gg.scala.obsidian.ffi.SignInReplaced
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncServerInfo
import gg.scala.obsidian.ffi.SyncStatus
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.generatePassword
import gg.scala.obsidian.ffi.passwordStrength
import gg.scala.obsidian.ffi.syncServerInfo
import java.io.File
import javax.crypto.Cipher

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultSession(
    path: String,
    keyAlias: String,
    private val accepts: (ProtectionLevel) -> Boolean = HARDWARE::contains,
    private val transport: SyncTransport = HttpSyncTransport(),
    authorize: (Cipher) -> Boolean = { false },
) : Vault {
    private val store = ObsidianStore(path)
    private val key = VaultKey(keyAlias, authorize)

    override fun exists(): Boolean = store.exists()

    override fun isLocked(): Boolean = store.isLocked()

    override fun deviceKeyEnrolled(): Boolean = deviceSlot() && key.usable()

    override fun deviceKeyLost(): Boolean = deviceSlot() && !key.usable()

    override fun deviceKeyOutdated(): Boolean = deviceSlot() && key.outdated()

    override fun hasRecoveryKey(): Boolean = exists() && store.unlockMethods().recoveryKey

    override fun deviceProtection(): ProtectionLevel? =
        if (deviceKeyEnrolled()) key.protectionLevel() else null

    override fun generate(length: Int, uppercase: Boolean, digits: Boolean, symbols: Boolean): ByteArray =
        generatePassword(length.toUInt(), uppercase, digits, symbols)

    override fun strength(password: ByteArray): PasswordStrength = passwordStrength(password)

    override fun create(password: ByteArray): String {
        store.createWithPendingRecoveryKey(
            NewProtection.Password(password, PasswordProfile.STANDARD),
        )
        return pendingRecoveryKey()
    }

    override fun accountId(): String? = store.accountId()

    override fun createAccount(password: ByteArray): AccountCreated =
        store.createAccount(password, PasswordProfile.STANDARD)

    override fun pendingRecoveryKey(): String = store.pendingNewRecoveryKey()?.grouped().orEmpty()

    override fun confirmRecoveryKey() = store.finishNewRecoveryKey(true)

    override fun unlockWithPassword(password: ByteArray) {
        store.unlock(Credential.Password(password))
        afterUnlock { dropLostDeviceKey(Credential.Password(password)) }
    }

    override fun unlockWithAccount(secretKey: ByteArray, password: ByteArray) {
        store.unlock(Credential.Account(secretKey, password))
        afterUnlock { dropLostDeviceKey(Credential.Account(secretKey, password)) }
    }

    override fun unlockWithDeviceKey() = store.unlock(Credential.Device(DeviceKey.Wrapping(key)))

    override fun unlockWithRecoveryKey(recoveryKey: ByteArray) {
        store.unlock(Credential.RecoveryKey(recoveryKey))
        afterUnlock { if (pendingRecoveryKey().isNotEmpty()) confirmRecoveryKey() }
        afterUnlock { dropLostDeviceKey(Credential.RecoveryKey(recoveryKey)) }
    }

    override fun setMasterPassword(recoveryKey: ByteArray, password: ByteArray) {
        if (deviceKeyLost()) store.removeDevice(Credential.RecoveryKey(recoveryKey), null)
        store.setMasterPassword(
            credential = Credential.RecoveryKey(recoveryKey),
            password = password,
            profile = PasswordProfile.STANDARD,
            mayHaveLeaked = false,
            recoveryKey = null,
            key = if (deviceKeyEnrolled()) DeviceKey.Wrapping(key) else null,
            transport = null,
        )
    }

    override fun enrolDeviceKey(password: ByteArray) {
        val replacing = deviceSlot()
        try {
            key.create()
            if (!accepts(key.protectionLevel())) throw UnacceptedProtection()
            store.enrolDevice(DeviceKey.Wrapping(key), Credential.Password(password), transport)
        } catch (refused: Exception) {
            if (!replacing && deviceSlot()) return
            key.discard()
            throw refused
        }
    }

    override fun removeDeviceKey(password: ByteArray) {
        try {
            store.removeDevice(Credential.Password(password), transport)
        } catch (refused: ObsidianException) {
            if (deviceSlot()) throw refused
        }
        key.discard()
    }

    override fun forgetDeviceKey() = key.discard()

    override fun lock() = store.lock()

    override fun close() = store.close()

    override fun personalVault(): String = vaults().first { it.personal }.id

    override fun vaults(): List<VaultView> = store.vaults()

    override fun editVault(vaultId: String, name: String, icon: VaultIcon?) = store.editVault(vaultId, name, icon)

    override fun accountName(): String? = store.accountName()

    override fun setAccountName(name: String?) = store.setAccountName(name)

    override fun items(query: String?): List<ItemSummary> = store.items(query?.takeIf(String::isNotBlank))

    override fun item(vaultId: String, itemId: String): ItemView = store.item(vaultId, itemId)

    override fun canEditItem(vaultId: String, itemId: String): Boolean = store.canEditItem(vaultId, itemId)

    override fun securityReportWithBreachCoverage(): SecurityReportWithBreachView =
        store.securityReportWithBreachCoverage()

    override fun flaggedItems(): List<FlaggedItemView> = store.flaggedItems()

    override fun breachPlan(): BreachPlanView = store.breachPlan(null, transport)

    override fun setBreachConsent(plan: BreachPlanView, allow: Boolean): BreachPlanView =
        store.setBreachConsent(null, plan.source.takeIf { allow }, plan.generation, transport)

    override fun runBreachCheck(plan: BreachPlanView): BreachRunView =
        store.runBreachCheck(null, requireNotNull(plan.source), plan.generation, transport)

    override fun dismissFinding(vaultId: String, itemId: String, check: SecurityCheck) =
        store.dismissFinding(vaultId, itemId, check)

    override fun showFinding(vaultId: String, itemId: String, check: SecurityCheck) =
        store.showFinding(vaultId, itemId, check)

    override fun reveal(vaultId: String, itemId: String, field: String): ByteArray =
        store.revealField(vaultId, itemId, field)

    override fun reveal(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray =
        store.revealFieldInGeneration(vaultId, itemId, field, generation)

    override fun oneTimeCode(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray =
        store.oneTimeCode(vaultId, itemId, field, generation)

    override fun unlockGeneration(): ULong = store.unlockGeneration()

    override fun saveLogin(input: LoginInput, generation: ULong): String =
        store.saveLoginInGeneration(input, generation)

    fun saveLogin(input: LoginInput): String = saveLogin(input, unlockGeneration())

    override fun useDeviceName(name: String, utcOffsetSeconds: Int) = store.useDeviceName(name, utcOffsetSeconds)

    override fun devices(): List<DeviceView> = store.devices()

    override fun unfinishedDeviceRemoval(): String? = store.unfinishedDeviceRemoval()

    override fun recoveryKeyChangeUnfinished(): Boolean = store.recoveryKeyChangeUnfinished()

    override fun removeDevice(deviceId: String, password: ByteArray): String = store.revokeDevice(
        deviceId = deviceId,
        credential = Credential.Password(password),
        key = carriedDeviceKey(password),
        password = password,
        recoveryKey = null,
        transport = transport,
        signIn = null,
    ).grouped()

    override fun replaceRecoveryKey(password: ByteArray): String = store.replaceSyncedRecoveryKey(
        credential = Credential.Password(password),
        key = carriedDeviceKey(password),
        password = password,
        transport = transport,
        signIn = null,
    ).grouped()

    override fun checkedNewRecoveryKey(): String = store.checkedNewRecoveryKey(transport).grouped()

    override fun confirmNewRecoveryKey(password: ByteArray) = store.confirmNewRecoveryKey(password)

    override fun signInReplaced(): SignInReplaced? = store.signInReplaced()

    override fun dismissSignInReplaced() = store.dismissSignInReplaced()

    override fun syncStatus(): SyncStatus = store.syncStatus()

    override fun syncNow(): SyncNowOutcome = store.syncNow(transport)

    override fun turnOnSync(serverUrl: String, invite: ByteArray?): SyncNowOutcome =
        store.turnOnSync(serverUrl, invite, transport)

    override fun serverInfo(serverUrl: String): SyncServerInfo =
        syncServerInfo(serverUrl, transport)

    override fun signUpServer(
        serverUrl: String,
        email: String?,
        secretKey: ByteArray,
        password: ByteArray,
    ): AccountSignUpResult = store.signUpServer(serverUrl, email, secretKey, password, transport)

    override fun signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: ByteArray,
        password: ByteArray,
    ): String = store.signInServer(serverUrl, accountId, secretKey, password, PasswordProfile.STANDARD, transport)

    override fun accountDeletionStatus(): AccountDeletionStatusView =
        store.accountDeletionStatus(transport)

    override fun scheduleAccountDeletion(
        secretKey: ByteArray,
        password: ByteArray,
    ): AccountDeletionStatusView = store.scheduleAccountDeletion(secretKey, password, transport)

    override fun cancelAccountDeletion() = store.cancelAccountDeletion(transport)

    override fun createBackup(): ByteArray = store.createBackup()

    override fun previewRestore(file: ByteArray, recoveryKey: ByteArray): RestorePreview =
        store.previewRestore(file, recoveryKey)

    override fun recountRestore(ticket: String): RestorePreview = store.recountRestore(ticket)

    override fun cancelRestore() = store.cancelRestore()

    override fun applyRestore(ticket: String): RestoreSummary = store.applyRestore(ticket, transport)

    override fun recoveryClaims(): List<RecoveryClaimView> = store.recoveryClaims(transport)

    override fun cancelRecovery(claimId: String) = store.cancelRecovery(claimId, transport)

    override fun emergencyRequests(): List<EmergencyRequestView> = store.emergencyRequests(transport)

    override fun denyEmergencyRequest(grantId: String) = store.denyEmergencyRequest(grantId, transport)

    private fun carriedDeviceKey(password: ByteArray): DeviceKey? {
        dropLostDeviceKey(Credential.Password(password), transport)
        return if (deviceKeyEnrolled()) DeviceKey.Wrapping(key) else null
    }

    private fun dropLostDeviceKey(credential: Credential, transport: SyncTransport? = null) {
        if (!deviceKeyLost()) return
        store.removeDevice(credential, transport)
        key.discard()
    }

    private fun afterUnlock(step: () -> Unit) = try {
        step()
    } catch (_: ObsidianException) {
    }

    private fun deviceSlot(): Boolean = exists() && store.unlockMethods().deviceKey

    companion object {
        const val VAULT_FILE = "vault.sqlite"
        const val KEY_ALIAS = "gg.scala.obsidian.device"
        private val HARDWARE = setOf(ProtectionLevel.STRONG_BOX, ProtectionLevel.TEE)

        fun open(context: Context, authorize: (Cipher) -> Boolean): VaultSession =
            VaultSession(File(context.filesDir, VAULT_FILE).path, KEY_ALIAS, authorize = authorize)
    }
}
