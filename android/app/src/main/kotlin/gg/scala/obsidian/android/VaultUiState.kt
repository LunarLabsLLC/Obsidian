package gg.scala.obsidian.android

import gg.scala.obsidian.android.backup.BackupState
import gg.scala.obsidian.android.backup.RestoreState
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.OpenedLogin
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityReportView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView

internal val BreachPlanView.available: Boolean
    get() = !policyUnknown && !refused && pinned == null && source == "https://api.pwnedpasswords.com"

internal val VaultView.shownIcon: VaultIcon
    get() = icon ?: if (personal) VaultIcon.HOME else VaultIcon.VAULT

enum class Field {
    PASSWORD,
    REPEAT,
    RECOVERY_KEY,
    TITLE,
    LAST_FOUR,
}

enum class Route {
    LOADING,
    WELCOME,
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
    NAME,
    DEVICES,
}

/**
 * @author Luna
 * @date 2026-12-27
 */
data class NameDraft(
    val name: String,
    val vaultId: String? = null,
    val icon: VaultIcon? = null,
    val saving: Boolean = false,
    val refused: String? = null,
    val failure: String? = null,
    val openedName: String = name,
    val openedIcon: VaultIcon? = icon,
)

/**
 * @author Luna
 * @date 2026-12-11
 */
data class LoginDraft(
    val itemId: String? = null,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val writtenPassword: String = "",
    val savedPassword: Boolean = false,
    val keepPassword: Boolean = savedPassword,
    val revealPassword: Boolean = false,
    val website: String = "",
    val note: String = "",
    val vaultId: String? = null,
    val opened: OpenedLogin? = null,
) {
    val isNew: Boolean get() = itemId == null
    val asOpened: LoginDraft get() = copy(opened = OpenedLogin(title, username, website, note))
    val passwordField: String get() = if (keepPassword) SAVED_PASSWORD else password
    val removesPassword: Boolean get() = savedPassword && !keepPassword && password.isEmpty()
    val passwordToWrite: String?
        get() = password.takeIf { if (it.isEmpty()) removesPassword else it != writtenPassword }

    override fun toString() = "LoginDraft"

    fun withPassword(typed: String, shown: String? = null): LoginDraft = when {
        typed == passwordField || (keepPassword && typed == shown) -> this
        shown != null -> copy(password = typed, keepPassword = false, revealPassword = true)
        savedPassword -> copy(password = typed.trim(SAVED_PASSWORD_DOT), keepPassword = false)
        else -> copy(password = typed)
    }
}

private const val SAVED_PASSWORD_DOT = '\u2219'
internal val SAVED_PASSWORD = "$SAVED_PASSWORD_DOT".repeat(12)
internal const val RECOVERY_KEY_MISMATCH =
    "That does not match your Recovery Key. Check the last group in the copy you saved."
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
    val findings: Map<Pair<String, String>, SecurityCheck> = emptyMap(),
    val vaults: List<VaultView> = emptyList(),
    val accountName: String? = null,
    val nameDraft: NameDraft? = null,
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
    val devicesOffered: Boolean = false,
    val devices: DevicesState? = null,
    val editableVaultId: String? = null,
    val syncLinked: Boolean = false,
    val syncing: Boolean = false,
    val syncOutcome: SyncNowOutcome? = null,
    val maintenanceEntry: Long? = null,
) {
    val securityBusy: Boolean
        get() = busy || securityLoading

    val removesName: Boolean
        get() = nameDraft?.run { vaultId == null && name.isBlank() && openedName.isNotEmpty() } == true

    val canSaveName: Boolean
        get() = nameDraft?.run { !saving && refused == null && (name.isNotBlank() || removesName) } == true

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

    override fun toString() = "VaultUiState"
}

internal val ItemView.password: ItemFieldView?
    get() = fields.singleOrNull { it.name == "password" && it.concealed }

internal fun ItemView.key(field: ItemFieldView): String =
    if (fields.count { it.name == field.name } > 1) field.id else field.name
