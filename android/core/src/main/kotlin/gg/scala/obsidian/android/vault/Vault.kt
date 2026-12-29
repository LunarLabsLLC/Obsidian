package gg.scala.obsidian.android.vault

import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.AccountDeletionStatusView
import gg.scala.obsidian.ffi.AccountSignUpResult
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.EmergencyRequestView
import gg.scala.obsidian.ffi.FlaggedItemView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.LoginInput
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

/**
 * @author Luna
 * @date 2026-12-11
 */
interface Vault {
    fun exists(): Boolean

    fun deviceKeyEnrolled(): Boolean

    fun deviceKeyLost(): Boolean

    fun deviceKeyOutdated(): Boolean

    fun hasRecoveryKey(): Boolean

    fun deviceProtection(): ProtectionLevel?

    fun generate(length: Int, uppercase: Boolean, digits: Boolean, symbols: Boolean): ByteArray

    fun strength(password: ByteArray): PasswordStrength

    fun create(password: ByteArray): String

    fun accountId(): String?

    fun createAccount(password: ByteArray): AccountCreated

    fun pendingRecoveryKey(): String

    fun confirmRecoveryKey()

    fun unlockWithPassword(password: ByteArray)

    fun unlockWithAccount(secretKey: ByteArray, password: ByteArray)

    fun unlockWithDeviceKey()

    fun unlockWithRecoveryKey(recoveryKey: ByteArray)

    fun setMasterPassword(recoveryKey: ByteArray, password: ByteArray)

    fun enrolDeviceKey(password: ByteArray)

    fun removeDeviceKey(password: ByteArray)

    fun forgetDeviceKey()

    fun lock()

    fun isLocked(): Boolean

    fun personalVault(): String

    fun vaults(): List<VaultView>

    fun editVault(vaultId: String, name: String, icon: VaultIcon?)

    fun accountName(): String?

    fun setAccountName(name: String?)

    fun items(query: String?): List<ItemSummary>

    fun item(vaultId: String, itemId: String): ItemView

    fun canEditItem(vaultId: String, itemId: String): Boolean

    fun securityReportWithBreachCoverage(): SecurityReportWithBreachView

    fun flaggedItems(): List<FlaggedItemView>

    fun breachPlan(): BreachPlanView

    fun setBreachConsent(plan: BreachPlanView, allow: Boolean): BreachPlanView

    fun runBreachCheck(plan: BreachPlanView): BreachRunView

    fun dismissFinding(vaultId: String, itemId: String, check: SecurityCheck)

    fun showFinding(vaultId: String, itemId: String, check: SecurityCheck)

    fun reveal(vaultId: String, itemId: String, field: String): ByteArray

    fun reveal(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray

    fun oneTimeCode(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray

    fun unlockGeneration(): ULong

    fun saveLogin(input: LoginInput, generation: ULong): String

    fun useDeviceName(name: String, utcOffsetSeconds: Int)

    fun devices(): List<DeviceView>

    fun unfinishedDeviceRemoval(): String?

    fun recoveryKeyChangeUnfinished(): Boolean

    fun removeDevice(deviceId: String, password: ByteArray): String

    fun replaceRecoveryKey(password: ByteArray): String

    fun checkedNewRecoveryKey(): String

    fun confirmNewRecoveryKey(password: ByteArray)

    fun signInReplaced(): SignInReplaced?

    fun dismissSignInReplaced()

    fun syncStatus(): SyncStatus

    fun syncNow(): SyncNowOutcome

    fun turnOnSync(serverUrl: String, invite: ByteArray? = null): SyncNowOutcome

    fun serverInfo(serverUrl: String): SyncServerInfo

    fun signUpServer(
        serverUrl: String,
        email: String? = null,
        secretKey: ByteArray,
        password: ByteArray,
    ): AccountSignUpResult

    fun signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: ByteArray,
        password: ByteArray,
    ): String

    fun accountDeletionStatus(): AccountDeletionStatusView

    fun scheduleAccountDeletion(secretKey: ByteArray, password: ByteArray): AccountDeletionStatusView

    fun cancelAccountDeletion()

    fun createBackup(): ByteArray

    fun previewRestore(file: ByteArray, recoveryKey: ByteArray): RestorePreview

    fun recountRestore(ticket: String): RestorePreview

    fun cancelRestore()

    fun applyRestore(ticket: String): RestoreSummary

    fun recoveryClaims(): List<RecoveryClaimView>

    fun cancelRecovery(claimId: String)

    fun emergencyRequests(): List<EmergencyRequestView>

    fun denyEmergencyRequest(grantId: String)

    fun close()
}
