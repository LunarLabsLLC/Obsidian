package gg.scala.obsidian.android

import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.PasswordStrength

enum class Field {
    PASSWORD,
    REPEAT,
    TITLE,
}

enum class Route {
    LOADING,
    CREATE,
    RECOVERY_KEY,
    UNLOCK,
    LIST,
    EDIT,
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
) {
    val isNew: Boolean get() = itemId == null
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
    val password: String = "",
    val repeat: String = "",
    val revealPassword: Boolean = false,
    val strength: PasswordStrength? = null,
    val recoveryKey: String = "",
    val biometricOffered: Boolean = false,
    val biometricStrong: Boolean = false,
    val protection: String? = null,
    val query: String = "",
    val items: List<ItemSummary> = emptyList(),
    val detail: ItemView? = null,
    val revealedField: String? = null,
    val revealedValue: String? = null,
    val copied: String? = null,
    val draft: LoginDraft? = null,
    val draftDirty: Boolean = false,
)
