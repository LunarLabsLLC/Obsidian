package gg.scala.obsidian.android

import gg.scala.obsidian.android.backup.BackupState
import gg.scala.obsidian.android.backup.RestoreState
import gg.scala.obsidian.android.signin.AccountKit
import gg.scala.obsidian.android.signin.SignInState
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityReportView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.VaultView

internal val BreachPlanView.available: Boolean
    get() = !policyUnknown && !refused && pinned == null && source == "https://api.pwnedpasswords.com"

enum class Field {
    PASSWORD,
    REPEAT,
    RECOVERY_KEY,
    TITLE,
    ADDRESS,
    ACCOUNT_ID,
    SECRET_KEY,
}

enum class Route {
    LOADING,
    WELCOME,
    INSTANCE,
    CONFIRM_INSTANCE,
    CONNECT,
    SIGN_IN,
    SCAN_KIT,
    CREATE,
    RECOVERY_KEY,
    UNLOCK,
    RECOVERY_UNLOCK,
    NEW_PASSWORD,
    LIST,
    EDIT,
    SETTINGS,
    DEVICE_UNLOCK,
    BACKUP,
    RESTORE,
}

/**
 * @author Luna
 * @date 2026-12-11
 */
data class LoginDraft(
    val itemId: String? = null,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val keepPassword: Boolean = false,
    val revealPassword: Boolean = false,
    val website: String = "",
    val note: String = "",
    val vaultId: String? = null,
) {
    val isNew: Boolean get() = itemId == null
}

internal const val REVEAL_MILLIS = 15_000L
internal const val CLIPBOARD_NOTE =
    "Obsidian clears it in ${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds while it runs."

internal fun codeMillisLeft(periodSeconds: UInt, nowMillis: Long): Long {
    val period = periodSeconds.toLong() * 1_000
    return period - nowMillis % period
}

/**
 * @author Luna
 * @date 2026-12-11
 */
data class VaultUiState(
    val route: Route = Route.LOADING,
    val busy: Boolean = false,
    val error: String? = null,
    val errorField: Field? = null,
    val notice: String? = null,
    val deviceUnlockOff: String? = null,
    val password: String = "",
    val repeat: String = "",
    val revealPassword: Boolean = false,
    val strength: PasswordStrength? = null,
    val recoveryKey: String = "",
    val recoveryOffered: Boolean = false,
    val biometricOffered: Boolean = false,
    val biometricStrong: Boolean = false,
    val screenLockReady: Boolean = false,
    val deviceUnlock: Boolean = false,
    val protection: ProtectionLevel? = null,
    val query: String = "",
    val items: List<ItemSummary> = emptyList(),
    val itemsLoading: Boolean = false,
    val vaults: List<VaultView> = emptyList(),
    val selectedVaultId: String? = null,
    val securityOpen: Boolean = false,
    val securityLoading: Boolean = false,
    val report: SecurityReportView? = null,
    val breachPlan: BreachPlanView? = null,
    val coverage: BreachCoverageView? = null,
    val runningCheck: BreachPlanView? = null,
    val breachNotice: String? = null,
    val detail: ItemView? = null,
    val detailLoading: Boolean = false,
    val revealedField: String? = null,
    val revealedValue: String? = null,
    val revealStartedAtNanos: Long? = null,
    val expiredReveal: String? = null,
    val copied: String? = null,
    val copiedRow: ItemSummary? = null,
    val generator: GeneratorState? = null,
    val draft: LoginDraft? = null,
    val draftDirty: Boolean = false,
    val draftSaving: Boolean = false,
    val backup: BackupState? = null,
    val restoreOffered: Boolean? = null,
    val restore: RestoreState? = null,
    val resuming: Boolean = false,
    val editableVaultId: String? = null,
    val syncLinked: Boolean = false,
    val syncing: Boolean = false,
    val syncOutcome: SyncNowOutcome? = null,
    val maintenanceEntry: Long? = null,
    val signIn: SignInState = SignInState(),
    val kit: AccountKit? = null,
    val syncedServer: String? = null,
) {
    val readyToLogIn: Boolean
        get() = signIn.accountId.isNotBlank() && signIn.secretKey.isNotBlank() && password.isNotEmpty()

    val securityBusy: Boolean
        get() = busy || securityLoading

    val canEditDetail: Boolean
        get() = editVaultId != null

    internal val editVaultId: String?
        get() {
            val item = detail?.summary?.takeIf { it.kind == "login" } ?: return null
            return item.vaultId.takeIf {
                it == editableVaultId && (!securityOpen || securityEntry?.editable == true)
            }
        }

    val securityEntry: SecurityEntryView?
        get() = detail?.summary?.let { item ->
            report?.entries?.firstOrNull { it.vaultId == item.vaultId && it.itemId == item.itemId }
        }
}

internal val ItemView.password: ItemFieldView?
    get() = fields.singleOrNull { it.name == "password" && it.concealed }
