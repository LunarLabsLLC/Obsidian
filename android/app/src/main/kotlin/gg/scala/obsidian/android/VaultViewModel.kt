package gg.scala.obsidian.android

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.Vault
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultViewModel(
    private val session: Vault,
    private val biometricsReady: () -> Boolean,
    private val copyToClipboard: (String, ByteArray) -> Unit,
    private val worker: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val state = MutableStateFlow(VaultUiState())
    val ui: StateFlow<VaultUiState> = state.asStateFlow()

    fun start() = work {
        val exists = session.exists()
        val offered = exists && session.deviceKeyEnrolled() && biometricsReady()
        state.update {
            it.copy(route = if (exists) Route.UNLOCK else Route.CREATE, biometricOffered = offered)
        }
    }

    fun password(value: String) = state.update {
        it.copy(
            password = value,
            error = null,
            strength = if (it.route == Route.CREATE) session.strength(value.toByteArray()) else null,
        )
    }

    fun repeat(value: String) = state.update { it.copy(repeat = value, error = null) }

    fun toggleReveal() = state.update { it.copy(revealPassword = !it.revealPassword) }

    fun createVault() {
        val typed = state.value
        if (typed.password != typed.repeat) {
            state.update { it.copy(error = "The two passwords are different.") }
            return
        }
        if (typed.strength == PasswordStrength.WEAK) {
            state.update { it.copy(error = "This password is too weak to protect a vault.") }
            return
        }
        work {
            val grouped = session.create(typed.password.toByteArray())
            state.update {
                it.copy(
                    route = Route.RECOVERY_KEY,
                    recoveryKey = grouped,
                    password = "",
                    repeat = "",
                    strength = null,
                )
            }
            enrol()
        }
    }

    fun recoveryKeySaved() {
        state.update { it.copy(recoveryKey = "", route = Route.LIST) }
        reload()
    }

    fun unlockWithPassword() {
        val typed = state.value.password
        work {
            session.unlockWithPassword(typed.toByteArray())
            state.update { it.copy(password = "", route = Route.LIST) }
            enrol()
            val items = session.items(state.value.query)
            state.update { it.copy(items = items) }
        }
    }

    fun unlockWithDeviceKey() = work {
        session.unlockWithDeviceKey()
        val items = session.items(null)
        state.update { it.copy(password = "", route = Route.LIST, items = items) }
    }

    fun lock() {
        session.lock()
        state.update {
            VaultUiState(
                route = Route.UNLOCK,
                biometricOffered = session.deviceKeyEnrolled() && biometricsReady(),
            )
        }
    }

    fun search(query: String) = work {
        val items = session.items(query)
        state.update { it.copy(query = query, items = items) }
    }

    fun open(item: ItemSummary) = work {
        val view = session.item(item.vaultId, item.itemId)
        state.update {
            it.copy(detail = view, revealedField = null, revealedValue = null, notice = null)
        }
    }

    fun closeDetail() = state.update {
        it.copy(detail = null, revealedField = null, revealedValue = null, notice = null)
    }

    fun newLogin() = state.update { it.copy(route = Route.EDIT, draft = LoginDraft()) }

    fun editDetail() {
        val view = state.value.detail ?: return
        val field = { name: String -> view.fields.firstOrNull { it.name == name }?.value.orEmpty() }
        state.update {
            it.copy(
                route = Route.EDIT,
                draft = LoginDraft(
                    itemId = view.summary.itemId,
                    title = view.summary.title,
                    username = field("username"),
                    keepPassword = view.fields.any { stored -> stored.name == "password" },
                    website = field("url"),
                    note = field("note"),
                ),
            )
        }
    }

    fun draft(change: (LoginDraft) -> LoginDraft) = state.update {
        it.copy(draft = it.draft?.let(change), error = null)
    }

    fun cancelDraft() = state.update { it.copy(route = Route.LIST, draft = null, error = null) }

    fun saveDraft() {
        val draft = state.value.draft ?: return
        if (draft.title.isBlank()) {
            state.update { it.copy(error = "Give this item a title.") }
            return
        }
        work {
            val vaultId = session.personalVault()
            val typed = draft.password.takeIf(String::isNotEmpty)?.toByteArray()
            val saved = session.saveLogin(
                LoginInput(
                    vaultId = vaultId,
                    itemId = draft.itemId,
                    title = draft.title.trim(),
                    username = draft.username.trim(),
                    password = typed,
                    website = draft.website.trim(),
                    note = draft.note,
                ),
            )
            val view = session.item(vaultId, saved)
            val items = session.items(state.value.query)
            state.update {
                it.copy(
                    route = Route.LIST,
                    draft = null,
                    detail = view,
                    revealedField = null,
                    revealedValue = null,
                    notice = if (draft.isNew) "Login saved" else "Changes saved",
                    items = items,
                )
            }
        }
    }

    fun reveal(name: String) {
        val view = state.value.detail ?: return
        if (state.value.revealedField == name) {
            state.update { it.copy(revealedField = null, revealedValue = null) }
            return
        }
        work {
            val value = session.reveal(view.summary.vaultId, view.summary.itemId, name)
            state.update {
                it.copy(revealedField = name, revealedValue = String(value, Charsets.UTF_8))
            }
        }
    }

    fun copy(name: String, label: String) {
        val view = state.value.detail ?: return
        work {
            copyToClipboard(label, session.reveal(view.summary.vaultId, view.summary.itemId, name))
            state.update { it.copy(notice = "$label copied. The clipboard clears in $CLEARS.") }
        }
    }

    fun clearNotice() = state.update { it.copy(notice = null) }

    private fun reload() = work {
        val items = session.items(state.value.query)
        state.update { it.copy(items = items) }
    }

    private fun enrol() {
        if (session.deviceKeyEnrolled() || !biometricsReady()) return
        try {
            session.enrolDeviceKey()
            state.update { it.copy(biometricOffered = true) }
        } catch (refused: Exception) {
            session.forgetDeviceKey()
            state.update { it.copy(biometricOffered = false) }
        }
    }

    private fun work(step: suspend () -> Unit) {
        viewModelScope.launch {
            state.update { it.copy(busy = true, error = null) }
            try {
                withContext(worker) { step() }
            } catch (failure: ObsidianException) {
                if (failure is ObsidianException.DeviceKey &&
                    failure.reason is DeviceKeyException.Invalidated
                ) {
                    session.forgetDeviceKey()
                    state.update { it.copy(biometricOffered = false) }
                }
                state.update { it.copy(error = message(failure)) }
            } catch (failure: DeviceKeyException) {
                state.update { it.copy(error = deviceKeyMessage(failure)) }
            } finally {
                state.update { it.copy(busy = false) }
            }
        }
    }

    private fun message(failure: ObsidianException): String = when (failure) {
        is ObsidianException.DeviceKey -> deviceKeyMessage(failure.reason)
        is ObsidianException.WrongCredential ->
            "That password did not unlock this vault. Check Caps Lock and your keyboard layout."
        is ObsidianException.PasswordTooWeak -> "This password is too weak to protect a vault."
        is ObsidianException.InvalidInput -> "Check the values you entered."
        is ObsidianException.Locked -> "This vault is locked."
        else -> "Obsidian could not finish that. Try again."
    }

    private fun deviceKeyMessage(reason: DeviceKeyException): String = when (reason) {
        is DeviceKeyException.Cancelled -> "Unlock with your master password, or try again."
        is DeviceKeyException.Invalidated ->
            "Biometric unlock was reset on this device. Unlock with your master password."
        is DeviceKeyException.Unavailable -> "This device's keystore is unavailable."
        else -> "This device's keystore refused the operation."
    }

    private companion object {
        val CLEARS = "${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds"
    }
}
