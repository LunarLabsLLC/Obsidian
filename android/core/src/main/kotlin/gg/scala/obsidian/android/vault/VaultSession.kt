package gg.scala.obsidian.android.vault

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import gg.scala.obsidian.android.vault.account.AccountEntry
import gg.scala.obsidian.android.vault.account.AccountRecord
import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.AccountDeletionStatusView
import gg.scala.obsidian.ffi.AccountSignUpResult
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.CheckedServer
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.DeviceKey
import gg.scala.obsidian.ffi.EmergencyRequestView
import gg.scala.obsidian.ffi.HostedAccount
import gg.scala.obsidian.ffi.HostedSignIn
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
import gg.scala.obsidian.ffi.RecoveryKitView
import gg.scala.obsidian.ffi.RestorePreview
import gg.scala.obsidian.ffi.RestoreSummary
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityReportWithBreachView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncServerInfo
import gg.scala.obsidian.ffi.SyncStatus
import gg.scala.obsidian.ffi.VaultView
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.builtInServerUrl
import gg.scala.obsidian.ffi.checkServer as checkAddress
import gg.scala.obsidian.ffi.generatePassword
import gg.scala.obsidian.ffi.parseRecoveryKitQr
import gg.scala.obsidian.ffi.passwordStrength
import gg.scala.obsidian.ffi.syncServerInfo
import java.io.File
import javax.crypto.Cipher

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultSession(
    private val path: String,
    keyAlias: String,
    private val accepts: (ProtectionLevel) -> Boolean = HARDWARE::contains,
    private val transport: SyncTransport = HttpSyncTransport(),
    authorize: (Cipher) -> Boolean = { false },
) : Vault {
    private val store = ObsidianStore(path)
    private val key = VaultKey(keyAlias, authorize)
    private val record = AccountRecord(path, "$keyAlias.secret")

    @Volatile
    private var signIn: HostedSignIn? = null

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

    override fun createAccount(password: ByteArray, serverUrl: String?): AccountCreated {
        val created = store.createAccount(password, PasswordProfile.STANDARD)
        try {
            record.write(created.accountId, serverUrl, created.secretKey)
        } catch (failed: ObsidianException) {
            created.secretKey.fill(0)
            store.lock()
            SQLiteDatabase.deleteDatabase(File(path))
            throw failed
        }
        return created
    }

    override fun hasLocalPassword(): Boolean = store.unlockMethods().password

    override fun secretKey(): ByteArray? = entry()?.let(record::secretKey)

    override fun syncedServer(): String? = entry()?.takeIf { it.synced }?.server

    override fun unfinishedSignUp(): String? {
        val entry = entry()?.takeUnless { it.synced } ?: return null
        val linked = store.syncStatus().takeIf { it.registered }?.serverUrl ?: return entry.server
        record.markSynced(entry, linked)
        return null
    }

    override fun finishSignUp(password: ByteArray) {
        val entry = entry() ?: throw ObsidianException.NotAllowed()
        val server = entry.server ?: throw ObsidianException.NotAllowed()
        record.secretKey(entry).consumed { secretKey ->
            if (server == builtInServer()) {
                store.signUpHosted(running(), secretKey, password, transport)
            } else {
                store.signUpServer(server, null, secretKey, password, transport)
            }
        }
        afterUnlock { record.markSynced(entry, server) }
    }

    override fun builtInServer(): String = builtInServerUrl()

    override fun checkServer(address: String): CheckedServer = checkAddress(address, transport)

    override fun beginSignIn(): String {
        cancelSignIn()
        return HostedSignIn().also { signIn = it }.browserUrl()
    }

    override fun finishSignIn(returnUrl: ByteArray): HostedAccount = running().finish(returnUrl, transport)

    override fun cancelSignIn() {
        signIn?.cancel()
        signIn = null
    }

    override fun readKit(serverUrl: String, payload: ByteArray): RecoveryKitView {
        val kit = if (serverUrl == builtInServer()) running().readKit(payload) else parseRecoveryKitQr(payload)
        kit.recoveryKey.fill(0)
        if (kit.serverUrl != serverUrl) {
            kit.secretKey.fill(0)
            throw ObsidianException.KitForAnotherAccount()
        }
        return kit
    }

    override fun pendingRecoveryKey(): String = store.pendingNewRecoveryKey()?.grouped().orEmpty()

    override fun confirmRecoveryKey() = store.finishNewRecoveryKey(true)

    override fun unlockWithPassword(password: ByteArray) {
        withCredential(password) {
            store.unlock(it)
            dropLostDeviceKey(it)
        }
    }

    override fun unlockWithAccount(secretKey: ByteArray, password: ByteArray) {
        store.unlock(Credential.Account(secretKey, password))
        dropLostDeviceKey(Credential.Account(secretKey, password))
    }

    override fun unlockWithDeviceKey() = store.unlock(Credential.Device(DeviceKey.Wrapping(key)))

    override fun unlockWithRecoveryKey(recoveryKey: ByteArray) {
        store.unlock(Credential.RecoveryKey(recoveryKey))
        afterUnlock { if (pendingRecoveryKey().isNotEmpty()) confirmRecoveryKey() }
        dropLostDeviceKey(Credential.RecoveryKey(recoveryKey))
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

    override fun enrolDeviceKey(password: ByteArray) = try {
        key.create()
        if (!accepts(key.protectionLevel())) throw UnacceptedProtection()
        withCredential(password) { store.enrolDevice(DeviceKey.Wrapping(key), it, transport) }
    } catch (refused: Exception) {
        key.discard()
        throw refused
    }

    override fun removeDeviceKey(password: ByteArray) {
        withCredential(password) { store.removeDevice(it, transport) }
        key.discard()
    }

    override fun forgetDeviceKey() = key.discard()

    override fun lock() = store.lock()

    override fun close() = store.close()

    override fun personalVault(): String = vaults().first { it.personal }.id

    override fun vaults(): List<VaultView> = store.vaults()

    override fun items(query: String?): List<ItemSummary> = store.items(query?.takeIf(String::isNotBlank))

    override fun item(vaultId: String, itemId: String): ItemView = store.item(vaultId, itemId)

    override fun canEditItem(vaultId: String, itemId: String): Boolean = store.canEditItem(vaultId, itemId)

    override fun securityReportWithBreachCoverage(): SecurityReportWithBreachView =
        store.securityReportWithBreachCoverage()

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
    ): String = recorded(accountId, serverUrl, secretKey) {
        store.signInServer(serverUrl, accountId, secretKey, password, PasswordProfile.STANDARD, transport)
    }

    override fun signInHosted(accountId: String, secretKey: ByteArray, password: ByteArray) {
        recorded(accountId, builtInServer(), secretKey) {
            store.signInHosted(running(), secretKey, password, PasswordProfile.STANDARD, transport)
        }
    }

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

    private fun running(): HostedSignIn = signIn ?: throw ObsidianException.SignInOver()

    private fun entry(): AccountEntry? = record.read()?.takeIf { exists() && it.account == accountId() }

    private fun recorded(typed: String, server: String, secretKey: ByteArray, signIn: () -> String): String {
        if (exists()) throw ObsidianException.AlreadyExists()
        val account = typed.filterNot { it.isWhitespace() || it == '-' }.lowercase()
        record.write(account, server, secretKey)
        val linked = try {
            signIn()
        } catch (refused: Exception) {
            if (!exists()) record.clear()
            throw refused
        }
        afterUnlock { record.read()?.let { record.markSynced(it, linked) } }
        return linked
    }

    private fun withCredential(password: ByteArray, step: (Credential) -> Unit) {
        val entry = entry() ?: return step(Credential.Password(password))
        record.secretKey(entry).consumed { step(Credential.Account(it, password)) }
    }

    private inline fun <T> ByteArray.consumed(step: (ByteArray) -> T): T = try {
        step(this)
    } finally {
        fill(0)
    }

    private fun dropLostDeviceKey(credential: Credential) = afterUnlock {
        if (deviceKeyLost()) {
            store.removeDevice(credential, transport)
            key.discard()
        }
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
