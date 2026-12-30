package gg.scala.obsidian.android

import android.content.ActivityNotFoundException
import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import gg.scala.obsidian.android.backup.BackupDocument
import gg.scala.obsidian.android.backup.BackupFailure
import gg.scala.obsidian.android.backup.BackupState
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.android.backup.PickedBackup
import gg.scala.obsidian.android.backup.RestoreFailure
import gg.scala.obsidian.android.backup.RestoreState
import gg.scala.obsidian.android.backup.RestoreStep
import gg.scala.obsidian.android.backup.counts
import gg.scala.obsidian.android.backup.review
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.devices.DevicesStep
import gg.scala.obsidian.android.devices.kitText
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH
import gg.scala.obsidian.android.vault.UnacceptedProtection
import gg.scala.obsidian.android.vault.Vault
import gg.scala.obsidian.android.vault.recoveryKeyCharacters
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachOutcome
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.DeviceKeyException
import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncStatus
import gg.scala.obsidian.ffi.VaultIcon
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultViewModel(
    private val session: Vault,
    private val biometricsReady: () -> Boolean,
    private val copyToClipboard: (String, ByteArray) -> Unit,
    private val strongBiometrics: () -> Boolean = { false },
    private val worker: CoroutineDispatcher = Dispatchers.IO,
    private val elapsedMillis: () -> Long = SystemClock::elapsedRealtime,
) : ViewModel() {
    private val state = MutableStateFlow(VaultUiState())
    private val gate = Any()
    private val reportGate = Any()
    private val itemWrites = Mutex()
    private var itemsRequest = 0L
    private var editorRequest = 0L
    private var draftWriteFrozen = false
    private var committedEditor: Long? = null
    private var generation = 0
    private var holder = -1
    private var nativeUnlockGeneration: ULong? = null
    private var syncRequest = 0L
    private var syncLink: Pair<String, String>? = null
    private var generatorRequest = 0
    private var generated: ByteArray? = null
    private var openedWith: ByteArray? = null
    private var lossDismissed = false
    private var detailPresentation = 0L
    private var securityRequest = 0L
    private var revealRequest = 0L
    private var rowCopyRequest = 0L
    private var revealExpiry: Job? = null
    private var backup: BackupState? = null
    private var backupRequest = 0
    private var sealedBackup: ByteArray? = null
    private var restore: RestoreState? = null
    private var restoreRequest = 0
    private var restoreHeldUntil: Long? = null
    private var restoreExpiry: Job? = null
    private val restoreLane = worker.limitedParallelism(1)
    private var heldKit: BackupDocument? = null
    private var findingsJob: Job? = null
    private val findingsLane = worker.limitedParallelism(1)
    val ui: StateFlow<VaultUiState> = state.asStateFlow()

    fun start() = work {
        val closed = closed()
        update { closed.copy(resuming = restore != null) }
    }

    fun useDeviceName(name: String, utcOffsetSeconds: Int) {
        refusal { session.useDeviceName(name, utcOffsetSeconds) }
    }

    fun password(value: String) {
        val strength = if (state.value.route in SETTING_A_PASSWORD) {
            value.toByteArray().consumed(session::strength)
        } else {
            null
        }
        state.update {
            it.copy(password = value, error = null, errorField = null, strength = strength)
        }
    }

    fun repeat(value: String) =
        state.update { it.copy(repeat = value, error = null, errorField = null) }

    fun startCreate() = state.update {
        if (it.route == Route.WELCOME) it.copy(route = Route.CREATE) else it
    }

    fun backToWelcome() = state.update {
        if (it.route == Route.CREATE && !it.busy) closed() else it
    }

    fun deviceUnlock(chosen: Boolean) = state.update { it.copy(deviceUnlock = chosen) }

    fun toggleReveal() = state.update { it.copy(revealPassword = !it.revealPassword) }

    fun newPasswordAccepted(): Boolean {
        val typed = state.value
        if (typed.password != typed.repeat) {
            state.update {
                it.copy(error = "The two passwords are different.", errorField = Field.REPEAT)
            }
            return false
        }
        if (typed.strength == PasswordStrength.WEAK) {
            state.update {
                it.copy(
                    error = "This password is too weak to protect a vault.",
                    errorField = Field.PASSWORD,
                )
            }
            return false
        }
        if (typed.strength == PasswordStrength.FAIR) {
            state.update {
                it.copy(
                    error = "This password is rated Fair. Make it longer or add another " +
                        "unrelated word until it is rated Good.",
                    errorField = Field.PASSWORD,
                )
            }
            return false
        }
        return true
    }

    fun createVault() {
        if (!newPasswordAccepted()) return
        val typed = state.value
        work {
            var enrolled = false
            val grouped = typed.password.toByteArray().consumed { password ->
                session.create(password).also {
                    enrolled = claim() && typed.deviceUnlock &&
                        refusal { session.enrolDeviceKey(password) } == null
                }
            }
            update {
                it.copy(
                    route = Route.RECOVERY_KEY,
                    recoveryKey = grouped,
                    password = "",
                    repeat = "",
                    strength = null,
                    error = CREATED_WITHOUT_DEVICE_UNLOCK.takeIf { typed.deviceUnlock && !enrolled },
                )
            }
        }
    }

    fun recoveryKeySaved() = work {
        session.confirmRecoveryKey()
        showItems()
    }

    fun unlockWithPassword() {
        val typed = state.value.password
        work {
            if (!awaitItemWrites()) return@work
            typed.toByteArray().consumed(session::unlockWithPassword)
            if (!claim()) return@work
            opened()
        }
    }

    fun unlockWithDeviceKey() = work {
        if (!awaitItemWrites()) return@work
        session.unlockWithDeviceKey()
        if (!claim()) return@work
        opened()
    }

    fun useRecoveryKey() = state.update {
        it.copy(route = Route.RECOVERY_UNLOCK, error = null, errorField = null)
    }

    fun useMasterPassword() = state.update {
        it.copy(route = Route.UNLOCK, error = null, errorField = null)
    }

    fun recoveryKey(typed: String) = state.update {
        it.copy(recoveryKey = recoveryKeyCharacters(typed), error = null, errorField = null)
    }

    fun unlockWithRecoveryKey() {
        val typed = state.value.recoveryKey
        work {
            if (!awaitItemWrites()) return@work
            val key = typed.toByteArray()
            try {
                session.unlockWithRecoveryKey(key)
            } catch (refused: ObsidianException) {
                key.fill(0)
                val mismatch = recoveryKeyMessage(refused)
                update {
                    it.copy(
                        error = mismatch ?: "Obsidian could not open this vault. Try again.",
                        errorField = mismatch?.let { Field.RECOVERY_KEY },
                    )
                }
                return@work
            }
            if (!claim(key)) {
                key.fill(0)
                return@work
            }
            val protection = session.deviceProtection()
            update {
                it.copy(
                    route = Route.NEW_PASSWORD,
                    recoveryKey = "",
                    password = "",
                    revealPassword = false,
                    protection = protection,
                )
            }
        }
    }

    fun setNewPassword() {
        if (!newPasswordAccepted()) return
        val typed = state.value.password
        work {
            val recoveryKey = openedWith() ?: return@work
            val refused = recoveryKey.consumed { key ->
                typed.toByteArray().consumed { password ->
                    refusal { session.setMasterPassword(key, password) }
                }
            }
            if (refused == null) {
                showItems(notice = "Master password changed")
            } else {
                update { it.copy(error = newPasswordMessage(refused), errorField = null) }
            }
        }
    }

    fun skipNewPassword() = work { showItems() }

    fun lock() {
        synchronized(gate) {
            generation++
            nativeUnlockGeneration = null
            clearGenerated()
            syncLink = null
            concealReveal()
            forgetRecoveryKey()
            if (state.value.route == Route.BACKUP && backup?.step !in OUTLIVES_LOCK) dropBackup()
            if (state.value.route == Route.RESTORE) interruptRestore()
            state.update { VaultUiState(deviceUnlockOff = it.deviceUnlockOff) }
        }
        session.lock()
        val closed = closed()
        synchronized(gate) { state.value = closed }
    }

    fun openGenerator() {
        synchronized(gate) {
            val current = state.value
            if (current.route != Route.EDIT || current.draft == null || current.draftSaving) return
            leaveDetail()
            state.update { it.copy(generator = GeneratorState(), notice = null) }
            regenerate { it }
        }
    }

    fun closeGenerator() {
        synchronized(gate) {
            if (state.value.generator == null) return
            clearGenerated()
            state.update { it.copy(generator = null) }
        }
    }

    fun regenerate(change: (GeneratorOptions) -> GeneratorOptions) {
        synchronized(gate) {
            val current = visibleGenerator() ?: return
            val options = change(current.options)
            clearGenerated()
            val request = generatorRequest
            state.update {
                it.copy(generator = GeneratorState(options))
            }
            viewModelScope.launch(worker) {
                if (synchronized(gate) { request != generatorRequest }) return@launch
                val result = try {
                    session.generate(options.length, options.uppercase, options.digits, options.symbols)
                } catch (_: ObsidianException) {
                    null
                }
                synchronized(gate) {
                    if (request != generatorRequest) {
                        result?.fill(0)
                    } else {
                        generated = result
                        state.update {
                            it.copy(generator = it.generator?.copy(ready = result != null, failed = result == null))
                        }
                    }
                }
            }
        }
    }

    fun toggleGeneratedReveal() {
        synchronized(gate) {
            val current = visibleGenerator() ?: return
            val result = generated ?: return
            state.update {
                val revealed = if (current.revealed == null) result.decodeToString() else null
                it.copy(generator = current.copy(revealed = revealed))
            }
        }
    }

    fun useGenerated() {
        synchronized(gate) {
            if (visibleGenerator() == null || state.value.draftSaving) return
            val result = generated ?: return
            val password = result.decodeToString()
            draft { it.withPassword(password).copy(revealPassword = false) }
            state.update { it.copy(draftDirty = true) }
            closeGenerator()
        }
    }

    private fun visibleGenerator(): GeneratorState? {
        val current = state.value
        return current.generator?.takeIf { current.route == Route.EDIT && current.draft != null }
    }

    private fun clearGenerated() {
        generatorRequest++
        generated?.fill(0)
        generated = null
    }

    fun openSettings() {
        synchronized(gate) {
            if (state.value.route != Route.LIST) return
            leaveDetail()
            state.update { it.copy(route = Route.SETTINGS, copied = null, notice = null) }
        }
        loadSettings()
    }

    private fun loadSettings() {
        work {
            val ready = biometricsReady()
            val strong = strongBiometrics()
            val protection = session.deviceProtection()
            val offered = try {
                !linked()
            } catch (_: ObsidianException) {
                null
            }
            val devices = try {
                managesDevices()
            } catch (_: ObsidianException) {
                false
            }
            update {
                if (it.route != Route.SETTINGS) return@update it
                it.copy(
                    screenLockReady = ready,
                    biometricStrong = strong,
                    protection = protection,
                    restoreOffered = offered,
                    devicesOffered = devices,
                )
            }
        }
    }

    fun syncNow() = currentWork().requestSync(perform = session::syncNow)

    fun turnOnSync(serverUrl: String, invite: ByteArray? = null) =
        currentWork().requestSync(serverUrl) {
            session.turnOnSync(serverUrl, invite)
        }

    private fun Work.requestSync(serverUrl: String? = null, perform: () -> SyncNowOutcome) {
        val request = beginSync(serverUrl) ?: return
        viewModelScope.launch(worker) {
            withItemWrites { runSync(request, serverUrl, perform) }
        }
    }

    private suspend fun Work.runSync(request: Long, serverUrl: String?, perform: () -> SyncNowOutcome) {
        if (!isCurrentSync(request)) return
        val before = try {
            session.syncStatus()
        } catch (failure: ObsidianException) {
            update {
                if (!isCurrentSync(request)) it else it.copy(
                    syncing = false,
                    error = if (serverUrl != null) syncMessage(failure) else it.error,
                    errorField = if (serverUrl != null) null else it.errorField,
                )
            }
            return
        }
        val link = before.registeredLink()
        val canSync = serverUrl != null || link != null
        if (!updateSyncLink(request, link) { it.copy(syncing = canSync) } || !canSync) return

        val result: Result<SyncNowOutcome> = try {
            val outcome = perform()
            Result.success(
                if (outcome is SyncNowOutcome.Maintenance && outcome.banner.isNullOrBlank()) {
                    SyncNowOutcome.Maintenance(null)
                } else outcome,
            )
        } catch (failure: ObsidianException) {
            Result.failure(failure)
        }
        if (!isCurrentSync(request)) return

        val expected = if (serverUrl == null) link else before.accountId to serverUrl
        val after: Result<SyncStatus> = try {
            Result.success(session.syncStatus())
        } catch (failure: ObsidianException) {
            Result.failure(failure)
        }
        val actual = after.getOrNull()?.registeredLink()
        val outcome = result.getOrNull()
        val failure = result.exceptionOrNull() ?: after.exceptionOrNull()
        refreshVaultCatalog(request)
        refreshCurrentItems()
        refusal { showDevices() }
        updateSyncLink(request, if (after.isSuccess) actual else link) {
            when {
                serverUrl != null && failure is ObsidianException -> it.copy(
                    syncing = false,
                    error = syncMessage(failure, before.serverUrl != null && before.serverUrl != serverUrl),
                    errorField = null,
                )
                after.isFailure || actual != expected -> it.copy(syncing = false)
                else -> it.copy(
                    syncing = false,
                    syncOutcome = outcome,
                    maintenanceEntry = if (outcome is SyncNowOutcome.Maintenance) {
                        it.maintenanceEntry ?: request
                    } else null,
                )
            }
        }
    }

    private fun syncMessage(failure: ObsidianException, differentServer: Boolean = false): String = when (failure) {
        is ObsidianException.NotAllowed -> if (differentServer) {
            "This vault is already linked to a different sync server."
        } else {
            "This vault could not be linked to the sync server."
        }
        is ObsidianException.InvalidInput -> "Check the sync server address and invite."
        is ObsidianException.SyncHttp -> "The sync server returned HTTP ${failure.status}."
        is ObsidianException.SyncTransport -> "Couldn’t reach the sync server. Try again."
        is ObsidianException.TooMuchHistory -> "This vault has too much history to connect to a server."
        else -> message(failure)
    }

    private fun SyncStatus.registeredLink(): Pair<String, String>? =
        serverUrl?.takeIf { registered && it.isNotBlank() }?.let { accountId to it }

    private fun setSyncLink(link: Pair<String, String>?, change: (VaultUiState) -> VaultUiState) {
        val changed = syncLink != link
        syncLink = link
        state.update {
            val current = if (changed) {
                it.copy(syncLinked = link != null, syncOutcome = null, maintenanceEntry = null)
            } else it
            change(current)
        }
    }

    fun closeSettings() = state.update { it.copy(route = Route.LIST, notice = null) }

    fun renameVault() = synchronized(gate) {
        val current = state.value
        if (current.route != Route.LIST || current.draft != null) return@synchronized
        val vault = current.vaults.firstOrNull { it.id == current.selectedVaultId } ?: return@synchronized
        leaveDetail()
        state.update {
            it.copy(
                route = Route.NAME,
                nameDraft = NameDraft(vault.name, vault.id, vault.shownIcon),
                copied = null,
                notice = null,
            )
        }
    }

    fun changeAccountName() = state.update {
        if (it.route != Route.SETTINGS) return@update it
        it.copy(route = Route.NAME, nameDraft = NameDraft(it.accountName.orEmpty()), notice = null)
    }

    fun typeName(name: String) = editName { it.copy(name = name, refused = null, failure = null) }

    fun chooseVaultIcon(icon: VaultIcon) = editName { it.copy(icon = icon, failure = null) }

    private fun editName(change: (NameDraft) -> NameDraft) = state.update {
        val draft = it.nameDraft?.takeUnless(NameDraft::saving) ?: return@update it
        it.copy(nameDraft = change(draft))
    }

    fun leaveName() = state.update { if (it.route == Route.NAME) it.withoutName() else it }

    private fun VaultUiState.withoutName(): VaultUiState = copy(
        route = if (nameDraft?.vaultId == null) Route.SETTINGS else Route.LIST,
        nameDraft = null,
    )

    fun saveName() = synchronized(gate) {
        val current = state.value
        val draft = current.nameDraft?.takeIf { current.canSaveName } ?: return@synchronized
        val saving = draft.copy(saving = true, failure = null)
        state.update { it.copy(nameDraft = saving) }
        val work = currentWork()
        viewModelScope.launch(worker) {
            work.withItemWrites {
                if (!work.isCurrent { it.nameDraft === saving }) return@withItemWrites
                try {
                    storeName(draft)
                    val vaults = session.vaults()
                    val accountName = session.accountName()
                    work.update {
                        val next = it.copy(vaults = vaults, accountName = accountName)
                        if (it.nameDraft === saving) next.withoutName() else next
                    }
                } catch (failure: ObsidianException) {
                    val tooLong = failure is ObsidianException.NameTooLong
                    val deleted = failure is ObsidianException.NotFound
                    work.update {
                        if (it.nameDraft !== saving) return@update it
                        it.copy(
                            nameDraft = draft.copy(
                                refused = NAME_TOO_LONG.takeIf { tooLong },
                                failure = (if (deleted) VAULT_DELETED else message(failure)).takeUnless { tooLong },
                            ),
                        )
                    }
                    if (deleted) {
                        work.refreshVaultCatalog(syncRequest)
                        work.refreshCurrentItems()
                    }
                }
            }
        }
    }

    private fun storeName(draft: NameDraft) {
        val typed = draft.name.trim().takeIf { draft.name != draft.openedName }
        if (draft.vaultId == null) {
            if (typed != null && typed != session.accountName().orEmpty()) session.setAccountName(typed.ifEmpty { null })
            return
        }
        val vault = session.vaults().firstOrNull { it.id == draft.vaultId } ?: throw ObsidianException.NotFound()
        val name = typed ?: vault.name
        val icon = draft.icon.takeIf { it != draft.openedIcon && it != vault.icon }
        if (name != vault.name || icon != null) session.editVault(vault.id, name, icon)
    }

    fun askToChangeDeviceUnlock() = state.update {
        it.copy(route = Route.DEVICE_UNLOCK, revealPassword = false, notice = null)
    }

    fun leaveDeviceUnlock() = state.update {
        it.copy(route = Route.SETTINGS, password = "", error = null, errorField = null)
    }

    fun turnOnDeviceUnlock() {
        changeDeviceUnlock("Device unlock is on", ::enrolmentMessage) {
            session.enrolDeviceKey(it)
            lossDismissed = false
        }
    }

    fun turnOffDeviceUnlock() =
        changeDeviceUnlock("Device unlock is off", ::removalMessage, session::removeDeviceKey)

    private fun changeDeviceUnlock(
        done: String,
        message: (Exception) -> String,
        step: (ByteArray) -> Unit,
    ) {
        val typed = state.value.password
        work {
            val refused = typed.toByteArray().consumed { refusal { step(it) } }
            val protection = session.deviceProtection()
            update { shown ->
                val next = shown.copy(
                    protection = protection,
                    deviceUnlockOff = shown.deviceUnlockOff.takeIf { protection == null },
                )
                when {
                    next.route != Route.DEVICE_UNLOCK -> next
                    refused == null -> next.copy(
                        route = Route.SETTINGS,
                        password = "",
                        notice = done,
                    )
                    else -> next.copy(
                        error = message(refused),
                        errorField = Field.PASSWORD.takeIf {
                            refused is ObsidianException.WrongCredential
                        },
                    )
                }
            }
        }
    }

    fun openBackup() {
        synchronized(gate) {
            if (state.value.route != Route.SETTINGS) return
            state.update { it.copy(route = Route.BACKUP, notice = null) }
            backup?.let {
                show(it)
                return
            }
            show(BackupState())
        }
        work {
            val step = backupReadiness()
            synchronized(gate) {
                if (backup == BackupState()) show(BackupState(step))
            }
        }
    }

    fun leaveBackup() {
        synchronized(gate) {
            if (state.value.route != Route.BACKUP) return
            if (backup?.step != BackupStep.WRITING) dropBackup()
            state.update { it.copy(route = Route.SETTINGS, backup = null) }
        }
        loadSettings()
    }

    fun showBackupKit() = work {
        val pending = session.pendingRecoveryKey()
        val devices = unfinishedDevices()
        if (devices != null) {
            val shown = synchronized(gate) {
                if (backup?.step != BackupStep.KEY_PENDING) return@work
                show(BackupState())
                update { it.copy(route = Route.DEVICES, devices = devices, backup = null) }
            }
            if (shown && devices.unfinished == null) withItemWrites { showKeptKit() }
            return@work
        }
        synchronized(gate) {
            if (backup?.step != BackupStep.KEY_PENDING) return@synchronized
            show(BackupState())
            if (pending.isNotEmpty()) {
                update { it.copy(route = Route.RECOVERY_KEY, recoveryKey = pending, backup = null) }
            }
        }
    }

    fun makeBackup() {
        val request = synchronized(gate) {
            if (state.value.route != Route.BACKUP || backup?.step != BackupStep.READY) return
            if (backup?.failure == BackupFailure.KEY_UNCONFIRMED_ELSEWHERE) return
            show(BackupState(BackupStep.MAKING))
            ++backupRequest
        }
        work {
            val sealed = try {
                session.createBackup()
            } catch (_: ObsidianException.RecoveryKeyUnconfirmedElsewhere) {
                settle(request, BackupState(failure = BackupFailure.KEY_UNCONFIRMED_ELSEWHERE))
                return@work
            } catch (_: ObsidianException) {
                null
            }
            val next = if (sealed != null) {
                BackupState(BackupStep.SEALED)
            } else {
                val step = backupReadiness()
                BackupState(step, BackupFailure.NOT_MADE.takeIf { step == BackupStep.READY })
            }
            settle(request, next, sealed)
        }
    }

    fun chooseBackupLocation(launch: () -> Unit) {
        val request = synchronized(gate) {
            if (state.value.route != Route.BACKUP || backup?.step != BackupStep.SEALED) return
            show(BackupState(BackupStep.CHOOSING))
            backupRequest
        }
        try {
            launch()
        } catch (_: ActivityNotFoundException) {
            settle(request, BackupState(failure = BackupFailure.NOT_WRITTEN))
        }
    }

    fun backupLocationChosen(document: BackupDocument?) {
        synchronized(gate) {
            val sealed = sealedBackup
            sealedBackup = null
            if (document == null) {
                if (sealed != null) show(BackupState())
                return
            }
            if (sealed == null) {
                if (backup == null && state.value.route in LOCKED_AFTER_RESTART) {
                    backup = BackupState(failure = BackupFailure.NOT_WRITTEN)
                }
                viewModelScope.launch(worker) { document.discardIfEmpty() }
                return
            }
            show(BackupState(BackupStep.WRITING))
            val request = backupRequest
            viewModelScope.launch(worker) { settle(request, written(document, sealed)) }
        }
    }

    private fun written(document: BackupDocument, sealed: ByteArray): BackupState = try {
        BackupState(BackupStep.SAVED, fileName = document.write(sealed))
    } catch (_: Exception) {
        BackupState(failure = BackupFailure.NOT_WRITTEN)
    }

    private fun backupReadiness(): BackupStep = try {
        when {
            !session.hasRecoveryKey() -> BackupStep.NO_KEY
            session.pendingRecoveryKey().isNotEmpty() ->
                if (openedAsNoDevice()) BackupStep.KEY_UNCHECKED else BackupStep.KEY_PENDING
            else -> BackupStep.READY
        }
    } catch (_: ObsidianException) {
        BackupStep.READY
    }

    private fun settle(request: Int, next: BackupState, sealed: ByteArray? = null) = synchronized(gate) {
        if (request != backupRequest) return@synchronized
        sealedBackup = sealed
        show(next)
    }

    private fun show(next: BackupState) {
        backup = next
        state.update { if (it.route == Route.BACKUP) it.copy(backup = next) else it }
    }

    private fun dropBackup() {
        backupRequest++
        sealedBackup = null
        backup = null
    }

    fun openDevices() {
        synchronized(gate) {
            val current = state.value
            if (current.route != Route.SETTINGS || !current.devicesOffered || current.busy) return
            state.update { it.copy(route = Route.DEVICES, devices = DevicesState(), notice = null) }
        }
        work {
            readAfterBusy({ it.route == Route.DEVICES }) { showDevices() }
            if (!isCurrent { it.devices?.signInReplaced != null }) return@work
            withItemWrites {
                val refused = refusal { session.checkedNewRecoveryKey() }
                if (refused !is ObsidianException.RecoveryKeyReplacedElsewhere) return@withItemWrites
                update { it.copy(devices = it.devices?.copy(keyReplaced = true)) }
            }
        }
    }

    fun leaveDevices() {
        synchronized(gate) {
            val current = state.value
            val shown = current.devices ?: return
            if (current.busy && shown.step != DevicesStep.LIST) return
            val back = shown.back()
            state.update {
                it.withoutPassword().copy(route = if (back == null) Route.SETTINGS else it.route, devices = back)
            }
            if (back != null) return
        }
        loadSettings()
    }

    fun askToRemoveDevice(device: DeviceView) = editDevices(DevicesStep.LIST) {
        if (device.thisDevice) it else it.copy(step = DevicesStep.REMOVE, target = device)
    }

    fun removeDevice() {
        val target = devicesAt(DevicesStep.REMOVE)?.target ?: return
        withTypedPassword { password -> advance { keyChange { session.removeDevice(target.deviceId, password) } } }
    }

    fun replaceRecoveryKey() {
        if (devicesAt(DevicesStep.KEY_REPLACED) == null) return
        withTypedPassword { password -> advance { keyChange { session.replaceRecoveryKey(password) } } }
    }

    fun endDevicesWarning() {
        if (devicesAt(DevicesStep.LIST)?.signInReplaced == null) return
        work {
            withItemWrites {
                advance {
                    session.dismissSignInReplaced()
                    val replaced = isCurrent { it.devices?.keyReplaced == true }
                    (if (replaced) DevicesStep.KEY_REPLACED else DevicesStep.LIST) to ""
                }
            }
        }
    }

    fun showNewKit() {
        if (state.value.busy || state.value.devices == null) return
        val cutOff = devicesAt(DevicesStep.LIST)?.run { devices.find { it.deviceId == unfinished } }
        if (cutOff != null) askToRemoveDevice(cutOff) else work { withItemWrites { showKeptKit() } }
    }

    private fun Work.showKeptKit() = advance {
        if (keyReplacementUnfinished()) DevicesStep.KEY_REPLACED to "" else keyChange(session::checkedNewRecoveryKey)
    }

    fun chooseKitLocation(launch: () -> Unit) {
        if (devicesAt(DevicesStep.KIT) == null) return
        try {
            launch()
        } catch (_: ActivityNotFoundException) {
            state.update { it.copy(error = BackupFailure.NOT_WRITTEN.message, errorField = null) }
        }
    }

    fun kitLocationChosen(document: BackupDocument?) {
        if (document == null) return
        synchronized(gate) {
            heldKit = document
            if (devicesAt(DevicesStep.KIT) == null) return
        }
        work { saveHeldKit() }
    }

    fun checkKit() = editDevices(DevicesStep.KIT) { it.copy(step = DevicesStep.CHECK_KIT, lastFour = "") }

    fun lastFour(typed: String) {
        val normalized = recoveryKeyCharacters(typed)
        if (normalized.length > LAST_FOUR) return
        state.update {
            it.copy(devices = it.devices?.copy(lastFour = normalized), error = null, errorField = null)
        }
    }

    fun confirmKit() {
        val shown = devicesAt(DevicesStep.CHECK_KIT) ?: return
        if (shown.lastFour.length != LAST_FOUR || state.value.password.isEmpty()) return
        if (shown.lastFour != recoveryKeyCharacters(shown.recoveryKey).takeLast(LAST_FOUR)) {
            state.update { it.copy(error = RECOVERY_KEY_MISMATCH, errorField = Field.LAST_FOUR) }
            return
        }
        withTypedPassword { password ->
            advance {
                val checked = keyChange(session::checkedNewRecoveryKey)
                if (checked.second != shown.recoveryKey) return@advance checked
                session.confirmNewRecoveryKey(password)
                DevicesStep.LIST to ""
            }
        }
    }

    private suspend fun Work.saveHeldKit() = withItemWrites {
        val document = synchronized(gate) { heldKit } ?: return@withItemWrites
        advance { keyChange(session::checkedNewRecoveryKey) }
        val kit = synchronized(gate) {
            if (!isCurrent()) return@withItemWrites
            heldKit = null
            state.value.devices?.takeIf { it.step == DevicesStep.KIT }
        }
        if (kit == null) {
            document.discardIfEmpty()
            return@withItemWrites
        }
        val written = kit.kitText(kit.recoveryKey).toByteArray().consumed { refusal { document.write(it) } == null }
        update {
            when {
                it.devices?.step != DevicesStep.KIT -> it
                written -> it.copy(devices = it.devices.copy(step = DevicesStep.CHECK_KIT))
                else -> it.copy(error = BackupFailure.NOT_WRITTEN.message, errorField = null)
            }
        }
    }

    private fun dropHeldKit() = synchronized(gate) { heldKit.also { heldKit = null } }?.discardIfEmpty()

    private fun devicesAt(step: DevicesStep): DevicesState? =
        state.value.run { devices?.takeIf { !busy && it.step == step } }

    private fun editDevices(at: DevicesStep, change: (DevicesState) -> DevicesState) = synchronized(gate) {
        val shown = devicesAt(at) ?: return@synchronized
        state.update { it.withoutPassword().copy(devices = change(shown)) }
    }

    private fun withTypedPassword(step: Work.(ByteArray) -> Unit) {
        val typed = state.value.password
        if (typed.isEmpty()) return
        work { withItemWrites { typed.toByteArray().consumed { step(it) } } }
    }

    private fun keyChange(change: () -> String): Pair<DevicesStep, String> = try {
        changedKey(change)
    } catch (_: ObsidianException.NotFound) {
        changedKey(session::checkedNewRecoveryKey)
    } catch (_: ObsidianException.DeviceAlreadyRemoved) {
        changedKey(session::checkedNewRecoveryKey)
    }

    private fun changedKey(change: () -> String): Pair<DevicesStep, String> = try {
        DevicesStep.KIT to change()
    } catch (_: ObsidianException.RecoveryKeyReplacedElsewhere) {
        DevicesStep.KEY_REPLACED to ""
    } catch (refused: ObsidianException.PasswordChangedElsewhere) {
        if (state.value.devices?.target == null) throw refused
        DevicesStep.REMOVED_WITH_OLD_PASSWORD to ""
    } catch (refused: ObsidianException.PasswordOutdated) {
        val target = state.value.devices?.target ?: throw refused
        val active = session.devices().any { it.deviceId == target.deviceId && it.removedAtEntry == null }
        (if (active) DevicesStep.NOT_REMOVED else DevicesStep.REMOVED_WITH_OLD_PASSWORD) to ""
    } catch (_: ObsidianException.NoPendingRecoveryKey) {
        DevicesStep.ALREADY_REMOVED to ""
    }

    private fun Work.advance(change: () -> Pair<DevicesStep, String>) {
        val (step, recoveryKey) = try {
            change()
        } catch (refused: ObsidianException) {
            showDevices()
            update {
                it.copy(
                    error = devicesMessage(refused),
                    errorField = Field.PASSWORD.takeIf { refused is ObsidianException.WrongCredential },
                )
            }
            if ((refused as? ObsidianException.DeviceKey)?.reason is DeviceKeyException.Invalidated) throw refused
            return
        }
        val fresh = readDevices()
        update {
            val shown = it.devices ?: return@update it
            val target = shown.target.takeIf { step != DevicesStep.LIST }
            val next = if (step == DevicesStep.ALREADY_REMOVED && target == null) DevicesStep.LIST else step
            it.withoutPassword().copy(
                devices = shown.refreshed(fresh).copy(
                    step = next,
                    target = target,
                    recoveryKey = recoveryKey,
                    lastFour = "",
                    keyReplaced = next == DevicesStep.KEY_REPLACED || (shown.keyReplaced && next == DevicesStep.LIST),
                ),
            )
        }
    }

    private fun Work.showDevices() {
        if (!isCurrent { it.route == Route.DEVICES }) return
        val fresh = readDevices()
        update { it.copy(devices = it.devices?.refreshed(fresh)) }
    }

    private fun readDevices(): DevicesState {
        val status = session.syncStatus()
        return DevicesState(
            devices = session.devices(),
            server = status.serverUrl.orEmpty(),
            accountId = status.accountId,
            unfinished = session.unfinishedDeviceRemoval(),
            kitPending = keyUnsaved(),
            signInReplaced = session.signInReplaced(),
        )
    }

    private fun managesDevices(): Boolean = try {
        session.accountId() == null && session.syncStatus().registeredLink() != null
    } catch (_: ObsidianException.NotAllowed) {
        false
    } catch (_: ObsidianException.NotEnrolled) {
        false
    }

    private fun openedAsNoDevice(): Boolean = refusal { session.syncStatus() } is ObsidianException.NotEnrolled

    private fun keyReplacementUnfinished(): Boolean =
        session.unfinishedDeviceRemoval() == null && session.recoveryKeyChangeUnfinished()

    private fun keyUnsaved(): Boolean = session.pendingRecoveryKey().isNotEmpty() || keyReplacementUnfinished()

    private fun unfinishedDevices(): DevicesState? =
        if ((session.unfinishedDeviceRemoval() != null || keyUnsaved()) && managesDevices()) readDevices() else null

    private fun VaultUiState.withoutPassword(): VaultUiState =
        copy(password = "", revealPassword = false, error = null, errorField = null)

    private fun devicesMessage(refused: ObsidianException): String = when (refused) {
        is ObsidianException.WrongCredential -> "That master password did not match. Try again."
        is ObsidianException.DeviceKey -> when (val reason = refused.reason) {
            is DeviceKeyException.Cancelled -> KeyPrompt.CONFIRM_SUBTITLE
            else -> deviceKeyMessage(reason)
        }
        is ObsidianException.PasswordChangedElsewhere, is ObsidianException.PasswordOutdated -> message(refused)
        is ObsidianException.SyncHttp if refused.status == FORBIDDEN -> syncMessage(refused)
        else -> "Obsidian could not finish this. Check your connection and try again."
    }

    fun openRestore() {
        synchronized(gate) {
            if (state.value.route != Route.SETTINGS || state.value.restoreOffered != true) return
            state.update { it.copy(route = Route.RESTORE, recoveryKey = "", notice = null) }
            show(RestoreState())
        }
    }

    fun leaveRestore() {
        synchronized(gate) {
            if (state.value.route != Route.RESTORE || restore?.step == RestoreStep.ADDING) return
            dropRestore()
            state.update { it.copy(route = Route.SETTINGS, restore = null, recoveryKey = "") }
        }
        viewModelScope.launch(restoreLane) { refusal { session.cancelRestore() } }
        loadSettings()
    }

    fun chooseRestoreFile(launch: () -> Unit) {
        synchronized(gate) {
            val shown = restore ?: return
            if (state.value.route != Route.RESTORE || shown.step !in CHOOSES_FILE) return
            stopHoldingRestore()
            show(shown.copy(step = RestoreStep.CHOOSING, failure = null))
            state.update { it.copy(recoveryKey = "", error = null, errorField = null) }
        }
        try {
            launch()
        } catch (_: ActivityNotFoundException) {
            restoreFileChosen { throw IOException() }
        }
    }

    fun restoreFileChosen(read: (() -> PickedBackup)?) {
        synchronized(gate) {
            val held = restore?.takeIf { it.step == RestoreStep.CHOOSING }
            if (held == null) {
                if (read != null && restore == null && state.value.route in LOCKED_AFTER_RESTART) {
                    show(RestoreState())
                }
                return
            }
            holdRestore()
            if (read == null) {
                show(held.copy(step = if (held.file == null) RestoreStep.FILE else RestoreStep.KEY))
                return
            }
            show(RestoreState(RestoreStep.READING))
            val request = restoreRequest
            viewModelScope.launch(worker) {
                val picked = try {
                    read()
                } catch (_: Exception) {
                    null
                }
                settleRestore(request) {
                    if (picked == null) {
                        RestoreState(failure = RestoreFailure.UNREADABLE)
                    } else {
                        RestoreState(RestoreStep.KEY, file = picked)
                    }
                }
            }
        }
    }

    fun openRestoreFile() {
        val typed = state.value.recoveryKey
        val (request, file) = synchronized(gate) {
            val file = restore?.takeIf { it.step == RestoreStep.KEY }?.file ?: return
            if (state.value.route != Route.RESTORE || typed.length != RECOVERY_KEY_LENGTH) return
            show(RestoreState(RestoreStep.OPENING, file = file))
            restoreRequest to file
        }
        work(on = restoreLane) {
            val settled = try {
                refuseLinkedRestore()
                val review = typed.toByteArray()
                    .consumed { session.previewRestore(file.sealed, it) }
                    .review(file.name)
                settleRestore(request) {
                    state.update { it.copy(recoveryKey = "") }
                    RestoreState(RestoreStep.REVIEW, review = review)
                }
            } catch (refused: ObsidianException) {
                val mismatch = backupKeyMessage(refused)
                settleRestore(request) {
                    if (mismatch != null) {
                        state.update { it.copy(error = mismatch, errorField = Field.RECOVERY_KEY) }
                    }
                    RestoreState(
                        step = RestoreStep.KEY,
                        file = file,
                        failure = RestoreFailure.of(refused, RestoreFailure.NOT_OPENED).takeIf { mismatch == null },
                    )
                }
            }
            if (!settled) refusal { session.cancelRestore() }
        }
    }

    fun addRestored() {
        val (request, shown) = synchronized(gate) {
            val shown = restore?.takeIf { it.step == RestoreStep.REVIEW } ?: return
            if (state.value.route != Route.RESTORE || shown.review?.counts?.addsNothing != false) return
            show(shown.copy(step = RestoreStep.ADDING))
            restoreRequest to shown
        }
        val review = shown.review ?: return
        work(on = restoreLane) {
            val next = try {
                refuseLinkedRestore()
                try {
                    RestoreState(RestoreStep.DONE, added = session.applyRestore(review.ticket).counts())
                } catch (_: ObsidianException.RestoreOutdated) {
                    shown.copy(
                        review = session.recountRestore(review.ticket).review(review.fileName),
                        recounts = shown.recounts + 1,
                    )
                }
            } catch (refused: ObsidianException) {
                refusal { session.cancelRestore() }
                RestoreState(failure = RestoreFailure.of(refused, RestoreFailure.NOT_ADDED))
            }
            settleRestore(request) { next }
        }
    }

    fun finishRestore() = work {
        val vaults = session.vaults()
        val accountName = session.accountName()
        val items = session.items(null)
        synchronized(gate) {
            if (restore?.step != RestoreStep.DONE || !isCurrent()) return@synchronized
            leaveDetail()
            itemsRequest++
            val shown = update {
                it.copy(
                    route = Route.LIST,
                    restore = null,
                    vaults = vaults,
                    accountName = accountName,
                    selectedVaultId = null,
                    query = "",
                    items = items,
                )
            }
            if (shown) dropRestore()
        }
    }

    private fun linked(): Boolean = session.syncStatus().let { it.serverUrl != null || it.registered }

    private fun refuseLinkedRestore() {
        if (linked()) throw ObsidianException.SyncRequired()
    }

    private fun settleRestore(request: Int, next: () -> RestoreState): Boolean = synchronized(gate) {
        if (request != restoreRequest) return false
        show(next())
        true
    }

    private fun show(next: RestoreState) {
        restore = next
        state.update {
            if (it.route == Route.RESTORE) it.copy(restore = next) else it.copy(resuming = true)
        }
    }

    private fun interruptRestore() {
        val step = restore?.step
        if (step == RestoreStep.CHOOSING || step == RestoreStep.READING) return
        dropRestore()
        if (step == RestoreStep.ADDING) restore = RestoreState(failure = RestoreFailure.INTERRUPTED)
    }

    private fun holdRestore() {
        stopHoldingRestore()
        restoreHeldUntil = elapsedMillis() + HOLD_RESTORE_MILLIS
        restoreExpiry = viewModelScope.launch {
            delay(HOLD_RESTORE_MILLIS)
            synchronized(gate) {
                if (state.value.route == Route.RESTORE) return@synchronized
                dropRestore()
                state.update { it.copy(resuming = false) }
            }
        }
    }

    private fun stopHoldingRestore() {
        restoreExpiry?.cancel()
        restoreExpiry = null
        restoreHeldUntil = null
    }

    private fun dropRestore() {
        stopHoldingRestore()
        restoreRequest++
        restore = null
    }

    fun leftForeground() = lock()

    fun selectVault(vaultId: String?) {
        synchronized(gate) {
            val current = state.value
            if (current.route != Route.LIST || current.securityOpen || current.draftSaving ||
                current.selectedVaultId == vaultId || (vaultId != null && current.vaults.none { it.id == vaultId })
            ) return

            leaveDetail()
            state.update {
                it.copy(
                    selectedVaultId = vaultId,
                    query = "",
                    items = emptyList(),
                    itemsLoading = true,
                    detail = null,
                    editableVaultId = null,
                    copied = null,
                    notice = null,
                    error = null,
                    errorField = null,
                )
            }
            loadItems(vaultId, "")
        }
    }

    fun search(query: String) = synchronized(gate) {
        val current = state.value
        if (holder != generation || (current.route != Route.LIST && current.route != Route.EDIT) ||
            current.securityOpen
        ) return@synchronized
        state.update { it.copy(query = query, itemsLoading = true, error = null, errorField = null) }
        loadItems(current.selectedVaultId, query)
    }

    private fun loadItems(vaultId: String?, query: String) {
        val request = ++itemsRequest
        val work = currentWork()
        viewModelScope.launch(worker) { work.refreshItems(request, vaultId, query, deferBusy = true) }
    }

    private fun scopedItems(vaultId: String?, query: String): List<ItemSummary> {
        val items = session.items(query)
        return if (vaultId == null) items else items.filter { it.vaultId == vaultId }
    }

    fun openSecurity() = synchronized(gate) {
        val current = state.value
        if (current.route != Route.LIST || current.busy || current.draft != null) return@synchronized
        leaveDetail()
        val request = ++securityRequest
        val wanted: (VaultUiState) -> Boolean = {
            request == securityRequest && it.route == Route.LIST && it.securityOpen
        }
        state.update {
            it.copy(
                securityOpen = true, securityLoading = true, detail = null, editableVaultId = null,
                copied = null, notice = null,
                error = null, errorField = null,
            )
        }
        read(wanted) {
            try {
                readAfterBusy(wanted) { refreshReport(wanted = wanted) }
            } finally {
                update { if (request == securityRequest) it.copy(securityLoading = false) else it }
            }
        }
    }

    fun closeSecurity() = synchronized(gate) {
        if (!state.value.securityOpen || state.value.draft != null) return@synchronized
        securityRequest++
        closeDetail()
        state.update {
            it.copy(
                securityOpen = false, securityLoading = false, report = null, breachPlan = null,
                coverage = null, breachNotice = null, error = null,
            )
        }
    }

    fun checkBreaches(plan: BreachPlanView) {
        val current = state.value
        if (!current.securityOpen || current.route != Route.LIST || current.securityBusy ||
            current.runningCheck != null || current.breachPlan !== plan || !plan.available ||
            plan.lookups == 0u || current.report?.checked != plan.passwords
        ) return
        work {
            val approved = try {
                when {
                    session.breachPlan() != plan -> null
                    plan.consent == BreachConsentState.ON -> plan
                    else -> session.setBreachConsent(plan, true)
                }
            } catch (_: ObsidianException) {
                refreshReport("Couldn’t confirm the breach check. Try again.")
                return@work
            }
            if (approved == null || approved != plan.copy(consent = BreachConsentState.ON)) {
                refreshReport("The check changed. Review the new details.")
                return@work
            }
            val started = update {
                it.copy(runningCheck = approved, breachPlan = if (it.securityOpen) approved else null, breachNotice = null)
            }
            if (started) viewModelScope.launch(worker) { runCheck(approved) }
        }
    }

    private fun Work.runCheck(approved: BreachPlanView) {
        val notice = try {
            val run = session.runBreachCheck(approved)
            when {
                run.outcome == BreachOutcome.REFUSED -> "Obsidian refused the breach source."
                run.outcome == BreachOutcome.OFF || run.source != approved.source || run.lookups != approved.lookups ->
                    "The check changed. Review the new details."
                run.outcome == BreachOutcome.PARTIAL && run.lookups == 1u -> "The lookup returned no usable answer."
                run.outcome == BreachOutcome.PARTIAL ->
                    "Incomplete. ${run.answered} of ${run.lookups} lookups returned usable answers."
                else -> null
            }
        } catch (_: ObsidianException) {
            "The breach check didn’t finish."
        }
        try {
            refreshReport(notice, approved)
        } catch (_: ObsidianException) {
            update { if (it.runningCheck === approved) it.copy(runningCheck = null) else it }
        }
    }

    fun turnOffBreaches(plan: BreachPlanView) {
        val current = state.value
        val refreshed = current.breachPlan ?: return
        if (!current.securityOpen || current.securityBusy ||
            refreshed.generation != plan.generation || current.draftSaving
        ) return
        work {
            session.setBreachConsent(refreshed, false)
            update { it.copy(runningCheck = null, breachNotice = null) }
            refreshReport()
        }
    }

    private fun Work.refreshReport(
        notice: String? = null,
        finished: BreachPlanView? = null,
        wanted: (VaultUiState) -> Boolean = { true },
    ) = synchronized(reportGate) {
        if (!isCurrent { wanted(it) && (finished == null || it.runningCheck === finished) }) return@synchronized
        val offered = try {
            session.breachPlan()
        } catch (failure: ObsidianException) {
            if (failure is ObsidianException.Busy) throw failure
            null
        }
        val result = try {
            session.securityReportWithBreachCoverage()
        } catch (failure: ObsidianException) {
            if (failure !is ObsidianException.Busy) {
                update {
                    if (wanted(it) && it.securityOpen) {
                        it.copy(report = null, detail = null, editableVaultId = null, breachPlan = null, coverage = null)
                    } else it
                }
            }
            throw failure
        }
        refreshFindings()
        val plan = offered?.takeIf { it.passwords == result.report.checked }
        val coverage = result.breach?.takeIf {
            plan != null && plan.available && plan.consent == BreachConsentState.ON &&
                it.source == plan.source && it.unchecked <= plan.lookups
        }
        val entries = result.report.entries.mapNotNull { entry ->
            val findings = entry.findings.filter { coverage != null || it.check != SecurityCheck.BREACHED }
            if (findings.isEmpty()) null else entry.copy(findings = findings)
        }.sortedWith(compareBy({ priority(it) }, { it.title }))
        update {
            when {
                !wanted(it) || (finished != null && it.runningCheck !== finished) -> it
                !it.securityOpen -> if (finished != null) it.copy(runningCheck = null) else it
                else -> it.copy(
                    report = result.report.copy(entries = entries),
                    breachPlan = plan,
                    coverage = coverage,
                    runningCheck = if (finished == null) it.runningCheck else null,
                    breachNotice = when {
                        finished != null -> notice.takeIf { plan == finished }
                        notice != null -> notice
                        plan == it.breachPlan -> it.breachNotice
                        else -> null
                    },
                )
            }
        }
    }

    private fun Work.refreshFindings() = synchronized(gate) {
        findingsJob?.cancel()
        findingsJob = viewModelScope.launch(findingsLane) {
            val flagged = try {
                readAfterBusy({ true }, session::flaggedItems) ?: return@launch
            } catch (_: ObsidianException) {
                emptyList()
            }
            update { it.copy(findings = flagged.associate { item -> (item.vaultId to item.itemId) to item.check }) }
        }
    }

    private fun priority(entry: SecurityEntryView): Int {
        val active = entry.findings.filterNot { it.dismissed }
        if (active.any { it.check == SecurityCheck.BREACHED }) return Int.MIN_VALUE
        if (active.any { it.check == SecurityCheck.REUSED }) return -1 - entry.sharesPasswordWith.size
        return active.firstOrNull()?.score?.toInt()?.coerceAtLeast(1) ?: Int.MAX_VALUE
    }

    fun toggleFinding(finding: SecurityFindingView) {
        val current = state.value
        val entry = current.securityEntry ?: return
        if (current.securityBusy || current.route != Route.LIST || !entry.editable) return
        if (entry.findings.none { it === finding }) return
        concealReveal()
        work {
            if (finding.dismissed) {
                session.showFinding(entry.vaultId, entry.itemId, finding.check)
            } else {
                session.dismissFinding(entry.vaultId, entry.itemId, finding.check)
            }
            refreshReport()
        }
    }

    fun openFinding(entry: SecurityEntryView) = synchronized(gate) {
        val current = state.value
        if (current.securityBusy || current.report?.entries?.any { it === entry } != true) return@synchronized
        open(entry.vaultId, entry.itemId, security = true)
    }

    fun open(item: ItemSummary) = open(item.vaultId, item.itemId, security = false)

    private fun open(vaultId: String, itemId: String, security: Boolean) = synchronized(gate) {
        val current = state.value
        if (current.route != Route.LIST || current.securityOpen != security) return@synchronized
        if (!security && current.selectedVaultId != null && current.selectedVaultId != vaultId) return@synchronized
        leaveDetail()
        val presentation = detailPresentation
        val wanted: (VaultUiState) -> Boolean = {
            presentation == detailPresentation && it.route == Route.LIST && it.securityOpen == security
        }
        state.update { it.copy(detailLoading = true, copied = null, error = null, errorField = null) }
        read(wanted) {
            try {
                val (view, editable) = readAfterBusy(wanted) { readDetail(vaultId, itemId) } ?: return@read
                synchronized(gate) {
                    if (isCurrent(wanted)) {
                        leaveDetail()
                        update { it.copy(detail = view, editableVaultId = editable, copied = null, notice = null) }
                    }
                }
            } finally {
                update { if (presentation == detailPresentation) it.copy(detailLoading = false) else it }
            }
        }
    }

    private fun readDetail(vaultId: String, itemId: String): Pair<ItemView, String?> {
        val view = session.item(vaultId, itemId)
        if (session.items(null).none { it.isSameItem(view.summary) }) throw ObsidianException.NotFound()
        return view to editableVault(view.summary)
    }

    fun closeDetail() = synchronized(gate) {
        leaveDetail()
        state.update { it.copy(detail = null, editableVaultId = null, copied = null, notice = null) }
    }

    private fun leaveDetail() {
        detailPresentation++
        concealReveal()
        state.update { it.copy(detailLoading = false) }
    }

    fun newLogin() = synchronized(gate) {
        val current = state.value
        if (current.route != Route.LIST || current.securityOpen) return@synchronized
        val destination = if (current.selectedVaultId == null) {
            current.vaults.firstOrNull { it.personal }
        } else {
            current.vaults.firstOrNull { it.id == current.selectedVaultId }
        } ?: return@synchronized
        editorRequest++
        leaveDetail()
        state.update { it.copy(route = Route.EDIT, draft = LoginDraft(vaultId = destination.id), draftDirty = false) }
    }

    fun editDetail(target: ItemSummary? = state.value.detail?.summary) = synchronized(gate) {
        val current = state.value
        val view = current.detail ?: return@synchronized
        if (!current.canEditDetail || current.securityBusy || !current.isShowing(target)) return@synchronized
        editorRequest++
        leaveDetail()
        val field = { name: String -> view.fields.firstOrNull { it.name == name }?.value.orEmpty() }
        state.update {
            if (!it.canEditDetail || it.securityBusy || !it.isShowing(target) || it.detail !== view) return@update it
            it.copy(
                route = Route.EDIT,
                draftDirty = false,
                draft = LoginDraft(
                    itemId = view.summary.itemId,
                    vaultId = view.summary.vaultId,
                    title = view.summary.title,
                    username = field("username"),
                    savedPassword = view.fields.any { stored -> stored.name == "password" },
                    website = field("url"),
                    note = field("note"),
                ).asOpened,
            )
        }
    }

    fun draft(change: (LoginDraft) -> LoginDraft) = synchronized(gate) {
        state.update {
            val draft = it.draft ?: return@update it
            if (it.draftSaving && draftWriteFrozen) return@update it
            val next = change(draft).copy(itemId = draft.itemId, vaultId = draft.vaultId)
            it.copy(
                draft = next,
                error = null,
                errorField = null,
                draftDirty = it.draftDirty || edited(draft, next),
            )
        }
        if (state.value.draft?.keepPassword == false) concealReveal()
    }

    fun cancelDraft() = synchronized(gate) {
        val current = state.value
        if (current.route != Route.EDIT || (current.draftSaving && draftWriteFrozen)) return@synchronized
        val written = current.draft?.takeIf { committedEditor == editorRequest }
        editorRequest++
        concealReveal()
        if (written != null) closeDetail()
        state.update {
            it.copy(
                route = Route.LIST,
                draft = null,
                draftDirty = false,
                error = null,
                errorField = null,
            )
        }
        if (written?.vaultId != null && written.itemId != null) {
            open(written.vaultId, written.itemId, current.securityOpen)
        } else {
            read({ true }) { refreshDetail(deferBusy = true) }
        }
    }

    fun saveDraft() = synchronized(gate) {
        val current = state.value
        if (current.route != Route.EDIT || current.draftSaving) return@synchronized
        val draft = current.draft ?: return@synchronized
        val vaultId = draft.vaultId ?: return@synchronized
        val nativeGeneration = nativeUnlockGeneration ?: return@synchronized
        if (draft.title.isBlank()) {
            state.update {
                it.copy(error = "Give this item a title.", errorField = Field.TITLE)
            }
            return@synchronized
        }
        val editor = editorRequest
        val itemId = draft.itemId
        val committed = committedEditor == editor
        draftWriteFrozen = !current.syncing || !itemWrites.isLocked
        state.update { it.copy(draftSaving = true) }
        work(savingDraft = true) {
            synchronized(gate) {
                if (!isCurrent { it.activeDraft(editor) === draft }) return@work
                draftWriteFrozen = true
            }
            if (itemId != null) {
                val shown = state.value
                val activeEdit = shown.detail?.summary?.itemId == itemId && shown.editVaultId == vaultId &&
                    shown.securityOpen == current.securityOpen
                if ((!committed && !activeEdit) || !canEditLogin(vaultId, itemId)) {
                    update { it.copy(editableVaultId = null, error = "This item can no longer be edited.") }
                    return@work
                }
            }
            if (!isCurrent { it.activeDraft(editor) === draft }) return@work
            val typed = draft.passwordToWrite?.toByteArray()
            val saved = try {
                session.saveLogin(
                    LoginInput(
                        vaultId = vaultId,
                        itemId = itemId,
                        title = draft.title.trim(),
                        username = draft.username.trim(),
                        password = typed,
                        website = draft.website.trim(),
                        note = draft.note,
                        opened = draft.opened,
                    ),
                    generation = nativeGeneration,
                )
            } finally {
                typed?.fill(0)
            }
            val savedDraft = draft.copy(
                itemId = saved,
                savedPassword = draft.keepPassword || draft.password.isNotEmpty(),
                writtenPassword = draft.password,
            ).asOpened.takeIf { it != draft } ?: draft
            update {
                if (it.activeDraft(editor) !== draft) return@update it
                committedEditor = editor
                it.copy(draft = savedDraft, draftDirty = false)
            }
            refreshCurrentItems()
            if (!isCurrent { it.activeDraft(editor) === savedDraft }) return@work
            val (view, editable) = if (current.securityOpen) null to null else readDetail(vaultId, saved)
            synchronized(gate) {
                if (!isCurrent { it.activeDraft(editor) === savedDraft }) return@synchronized
                concealReveal()
                update {
                    it.copy(
                        route = Route.LIST,
                        draft = null,
                        draftDirty = false,
                        detail = view,
                        editableVaultId = editable,
                        report = null,
                        notice = if (draft.isNew) "Login saved" else "Changes saved",
                    )
                }
            }
            if (current.securityOpen) refreshReport()
        }
    }

    private fun VaultUiState.activeDraft(editor: Long): LoginDraft? =
        draft.takeIf { route == Route.EDIT && editorRequest == editor }

    private fun concealReveal(expiredField: String? = null) {
        synchronized(gate) {
            revealRequest++
            revealExpiry?.cancel()
            revealExpiry = null
            state.update {
                it.copy(
                    revealedField = null,
                    revealedValue = null,
                    revealStartedAtNanos = null,
                    expiredReveal = expiredField,
                )
            }
        }
    }

    fun reveal(name: String) = synchronized(gate) {
        val shown = state.value
        val view = shown.detail ?: return@synchronized
        if (!shown.canReveal(name)) return@synchronized
        concealReveal()
        if (shown.revealedField == name) return@synchronized
        val request = revealRequest
        val wanted: (VaultUiState) -> Boolean = {
            request == revealRequest && it.canReveal(name) && it.detail?.summary.isSameItem(view.summary)
        }
        state.update { it.copy(error = null, errorField = null) }
        read(wanted) {
            val value = readAfterBusy(wanted) {
                readField(view, name)
            } ?: return@read
            value.consumed { bytes ->
                synchronized(gate) {
                    if (!isCurrent(wanted)) return@consumed
                    update {
                        it.copy(
                            revealedField = name,
                            revealedValue = bytes.decodeToString(),
                            revealStartedAtNanos = System.nanoTime(),
                        )
                    }
                    revealExpiry = viewModelScope.launch {
                        val turnover = view.fields.firstOrNull { view.key(it) == name }?.codePeriod
                            ?.let { codeMillisLeft(it, System.currentTimeMillis()) }
                            ?.takeIf { it < REVEAL_MILLIS }
                        if (turnover != null) {
                            delay(turnover)
                            refreshCode(view, name, wanted)
                        }
                        delay(REVEAL_MILLIS - (turnover ?: 0))
                        synchronized(gate) {
                            if (isCurrent(wanted)) concealReveal(expiredField = name)
                        }
                    }
                }
            }
        }
    }

    private fun VaultUiState.canReveal(name: String): Boolean = route == Route.LIST ||
        (route == Route.EDIT && name == "password" && draft?.keepPassword == true &&
            draft.itemId == detail?.summary?.itemId)

    private fun readField(view: ItemView, name: String): ByteArray {
        val item = view.summary
        return if (view.fields.any { view.key(it) == name && it.codePeriod != null }) {
            session.oneTimeCode(item.vaultId, item.itemId, name, session.unlockGeneration())
        } else {
            session.reveal(item.vaultId, item.itemId, name)
        }
    }

    private fun refreshCode(view: ItemView, name: String, wanted: (VaultUiState) -> Boolean) = read(wanted) {
        val value = readAfterBusy(wanted) { readField(view, name) } ?: return@read
        value.consumed { bytes ->
            synchronized(gate) {
                if (isCurrent(wanted)) {
                    update { if (it.revealedField == name) it.copy(revealedValue = bytes.decodeToString()) else it }
                }
            }
        }
    }

    fun copy(name: String, label: String, target: ItemSummary? = state.value.detail?.summary) = synchronized(gate) {
        val item = target ?: return@synchronized
        val shown = state.value
        if (!shown.isShowing(item)) return@synchronized
        val view = shown.detail
        val presentation = detailPresentation
        val request = revealRequest
        val nativeGeneration = nativeUnlockGeneration ?: return@synchronized
        val wanted: (VaultUiState) -> Boolean = {
            request == revealRequest && presentation == detailPresentation && it.isShowing(item)
        }
        read(wanted) {
            val code = view?.fields?.any { view.key(it) == name && it.codePeriod != null } == true
            copySecret(item, name, label, nativeGeneration, wanted, code) { it.copy(copied = name) }
        }
    }

    fun copyPassword(target: ItemSummary) = synchronized(gate) {
        val nativeGeneration = nativeUnlockGeneration ?: return@synchronized
        val request = ++rowCopyRequest
        val editing = state.value.route == Route.EDIT
        val wanted: (VaultUiState) -> Boolean = {
            request == rowCopyRequest && !it.securityOpen && target in it.items &&
                (it.route == Route.LIST || (editing && it.route == Route.EDIT))
        }
        if (target.kind != "login" || !wanted(state.value)) return@synchronized
        read(wanted) {
            val view = readAfterBusy(wanted) { session.item(target.vaultId, target.itemId) } ?: return@read
            val password = view.password
            if (password == null) {
                update { if (wanted(it)) it.copy(notice = "${target.title} has no password") else it }
                return@read
            }
            copySecret(target, view.key(password), "Password", nativeGeneration, wanted) {
                it.copy(copiedRow = target)
            }
        }
    }

    private suspend fun Work.copySecret(
        item: ItemSummary,
        name: String,
        label: String,
        nativeGeneration: ULong,
        wanted: (VaultUiState) -> Boolean,
        code: Boolean = false,
        copied: (VaultUiState) -> VaultUiState,
    ) {
        val value = try {
            readAfterBusy(wanted) {
                if (code) {
                    session.oneTimeCode(item.vaultId, item.itemId, name, nativeGeneration)
                } else {
                    session.reveal(item.vaultId, item.itemId, name, nativeGeneration)
                }
            }
        } catch (_: ObsidianException.Locked) {
            null
        } ?: return
        value.consumed { bytes ->
            withContext(Dispatchers.Main.immediate) {
                synchronized(gate) {
                    if (isCurrent(wanted) && unlockedGeneration() == nativeGeneration) {
                        copyToClipboard(label, bytes)
                        update { copied(it).copy(notice = "$label copied. $CLIPBOARD_NOTE") }
                    }
                }
            }
        }
    }

    private fun VaultUiState.isShowing(target: ItemSummary?): Boolean =
        route == Route.LIST && draft == null && !detailLoading && target.isSameItem(detail?.summary)

    private fun ItemSummary?.isSameItem(other: ItemSummary?): Boolean =
        this != null && vaultId == other?.vaultId && itemId == other.itemId

    private fun editableVault(item: ItemSummary): String? =
        item.vaultId.takeIf { item.kind == "login" && canEditLogin(it, item.itemId) }

    private fun canEditLogin(vaultId: String, itemId: String): Boolean = try {
        session.canEditItem(vaultId, itemId)
    } catch (failure: ObsidianException) {
        if (failure is ObsidianException.Busy) throw failure
        false
    }

    private fun unlockedGeneration(): ULong? = try {
        session.unlockGeneration()
    } catch (_: ObsidianException) {
        null
    }

    private fun read(wanted: (VaultUiState) -> Boolean, step: suspend Work.() -> Unit) {
        val work = currentWork()
        viewModelScope.launch(worker) {
            try {
                work.step()
            } catch (failure: ObsidianException) {
                work.update {
                    if (wanted(it)) it.copy(error = message(failure), errorField = null) else it
                }
            }
        }
    }

    fun clearNotice() = state.update { it.copy(notice = null) }

    fun dismissDeviceUnlockOff() {
        lossDismissed = true
        state.update { it.copy(deviceUnlockOff = null) }
    }

    fun clearCopied() = state.update { it.copy(copied = null, copiedRow = null) }

    private fun edited(before: LoginDraft?, after: LoginDraft?): Boolean =
        after != null && before?.copy(revealPassword = after.revealPassword) != after

    private suspend fun Work.opened() {
        val pending = session.pendingRecoveryKey()
        if (pending.isNotEmpty() && !managesDevices() && !openedAsNoDevice()) {
            update { it.copy(password = "", route = Route.RECOVERY_KEY, recoveryKey = pending) }
            return
        }
        showItems()
    }

    private suspend fun Work.showItems(notice: String? = null) {
        val nativeGeneration = session.unlockGeneration()
        val vaults = session.vaults()
        val accountName = session.accountName()
        val items = session.items(null)
        val devices = unfinishedDevices()
        val shown = update {
            nativeUnlockGeneration = nativeGeneration
            forgetRecoveryKey()
            it.copy(
                route = if (devices == null) home() else Route.DEVICES,
                devices = devices,
                backup = backup,
                restore = restore,
                recoveryKey = "",
                password = "",
                repeat = "",
                strength = null,
                vaults = vaults,
                accountName = accountName,
                selectedVaultId = null,
                query = "",
                items = items,
                notice = notice,
            )
        }
        if (shown) {
            refreshFindings()
            if (devices != null) saveHeldKit() else dropHeldKit()
            requestSync(perform = session::syncNow)
        }
    }

    private fun home(): Route {
        if (restoreHeldUntil?.let { elapsedMillis() >= it } == true) dropRestore()
        return when {
            restore != null -> Route.RESTORE
            backup != null -> Route.BACKUP
            else -> Route.LIST
        }
    }

    private fun forgetRecoveryKey() {
        openedWith?.fill(0)
        openedWith = null
    }

    private fun refusal(step: () -> Unit): Exception? = try {
        step()
        null
    } catch (refused: Exception) {
        refused
    }

    private fun closed(): VaultUiState {
        val exists = session.exists()
        val ready = biometricsReady()
        return VaultUiState(
            route = if (exists) Route.UNLOCK else Route.WELCOME,
            biometricOffered = ready && session.deviceKeyEnrolled(),
            biometricStrong = strongBiometrics(),
            screenLockReady = ready,
            recoveryOffered = session.hasRecoveryKey(),
            deviceUnlockOff = state.value.deviceUnlockOff
                ?: lossReason(ready).takeIf { !lossDismissed && session.deviceKeyLost() },
            resuming = restore != null,
        )
    }

    private fun lossReason(screenLockReady: Boolean): String = when {
        session.deviceKeyOutdated() -> DEVICE_KEY_OUTDATED
        screenLockReady -> SCREEN_LOCK_CHANGED
        else -> SCREEN_LOCK_REMOVED
    }

    public override fun onCleared() {
        synchronized(gate) {
            generation++
            nativeUnlockGeneration = null
            clearGenerated()
            forgetRecoveryKey()
            dropBackup()
            dropRestore()
            dropHeldKit()
            syncLink = null
            state.value = VaultUiState()
        }
        session.lock()
        session.close()
    }

    private inline fun <T> ByteArray.consumed(step: (ByteArray) -> T): T = try {
        step(this)
    } finally {
        fill(0)
    }

    private fun currentWork(): Work = synchronized(gate) { Work(generation) }

    private fun work(
        savingDraft: Boolean = false,
        on: CoroutineDispatcher = worker,
        step: suspend Work.() -> Unit,
    ) {
        val work = currentWork()
        viewModelScope.launch {
            val started = work.update {
                it.copy(
                    busy = true,
                    draftSaving = savingDraft || it.draftSaving,
                    error = null,
                    errorField = null,
                )
            }
            if (!started) return@launch
            try {
                withContext(on) {
                    if (savingDraft) work.withItemWrites { work.step() } else work.step()
                }
            } catch (failure: ObsidianException) {
                if (failure is ObsidianException.DeviceKey &&
                    failure.reason is DeviceKeyException.Invalidated
                ) {
                    val reason = lossReason(biometricsReady())
                    if (work.update { it.copy(biometricOffered = false, deviceUnlockOff = reason) }) {
                        session.forgetDeviceKey()
                    }
                } else {
                    work.update { it.copy(error = message(failure), errorField = null) }
                }
            } catch (failure: DeviceKeyException) {
                work.update { it.copy(error = deviceKeyMessage(failure), errorField = null) }
            } finally {
                if (!work.update { it.copy(busy = false, draftSaving = !savingDraft && it.draftSaving) }) {
                    work.release()
                }
            }
        }
    }

    private inner class Work(private val era: Int) {
        private var openedSession = false

        fun isCurrent(wanted: (VaultUiState) -> Boolean = { true }): Boolean = synchronized(gate) {
            era == generation && wanted(state.value)
        }

        suspend fun awaitItemWrites(): Boolean = itemWrites.withLock { isCurrent { true } }

        suspend fun withItemWrites(step: suspend () -> Unit) = itemWrites.withLock {
            if (isCurrent { true }) step()
        }

        suspend fun <T> readAfterBusy(wanted: (VaultUiState) -> Boolean, read: () -> T): T? {
            if (!isCurrent(wanted)) return null
            return try {
                read()
            } catch (_: ObsidianException.Busy) {
                itemWrites.withLock { if (isCurrent(wanted)) read() else null }
            }
        }

        fun refreshVaultCatalog(request: Long) {
            val (vaults, accountName) = try {
                session.vaults() to session.accountName()
            } catch (failure: ObsidianException) {
                update {
                    if (isCurrentSync(request)) it.copy(error = message(failure), errorField = null) else it
                }
                return
            }
            synchronized(gate) {
                if (!isCurrentSync(request)) return
                val current = state.value
                val selected = current.selectedVaultId?.takeIf { id -> vaults.any { it.id == id } }
                val removed = current.vaults.any { old -> vaults.none { it.id == old.id } }
                val clearDetail = selected != current.selectedVaultId ||
                    current.detail?.let { detail -> vaults.none { it.id == detail.summary.vaultId } } == true
                if (clearDetail || (removed && current.detailLoading)) leaveDetail()
                update {
                    it.copy(
                        vaults = vaults,
                        accountName = accountName,
                        selectedVaultId = selected,
                        detail = if (clearDetail) null else it.detail,
                        editableVaultId = if (clearDetail) null else it.editableVaultId,
                        copied = if (clearDetail) null else it.copied,
                    )
                }
            }
        }

        suspend fun refreshCurrentItems() {
            val (request, vaultId, query) = synchronized(gate) {
                if (era != generation) return
                val current = state.value
                Triple(++itemsRequest, current.selectedVaultId, current.query)
            }
            refreshItems(request, vaultId, query)
            refreshDetail()
            refreshFindings()
        }

        suspend fun refreshDetail(deferBusy: Boolean = false) {
            val (shown, presentation, reveal) = synchronized(gate) {
                Triple(state.value.detail ?: return, detailPresentation, revealRequest to state.value.revealedField)
            }
            val (request, field) = reveal
            val item = shown.summary
            val wanted: (VaultUiState) -> Boolean = {
                presentation == detailPresentation && it.route != Route.EDIT && it.detail === shown
            }
            val read = {
                try {
                    val (view, editable) = readDetail(item.vaultId, item.itemId)
                    val stored = view.fields.any { view.key(it) == field }
                    Triple(view, editable, if (field != null && stored) readField(view, field) else null)
                } catch (_: ObsidianException.NotFound) {
                    null
                }
            }
            if (!isCurrent(wanted)) return
            try {
                val fresh = if (deferBusy) readAfterBusy(wanted, read) else read()
                if (fresh == null) {
                    if (isCurrent { wanted(it) && it.securityOpen }) refreshReport()
                    synchronized(gate) { if (isCurrent(wanted)) closeDetail() }
                    return
                }
                val (view, editable, value) = fresh
                try {
                    synchronized(gate) {
                        if (!isCurrent(wanted)) return
                        val revealed = field != null && request == revealRequest
                        if (revealed && value == null) concealReveal()
                        update {
                            it.copy(
                                detail = view,
                                editableVaultId = editable,
                                revealedValue = if (revealed) value?.decodeToString() else it.revealedValue,
                            )
                        }
                    }
                } finally {
                    value?.fill(0)
                }
            } catch (failure: ObsidianException) {
                update { if (wanted(it)) it.copy(error = message(failure), errorField = null) else it }
            }
        }

        suspend fun refreshItems(request: Long, vaultId: String?, query: String, deferBusy: Boolean = false) {
            val wanted: (VaultUiState) -> Boolean = { request == itemsRequest }
            if (!isCurrent(wanted)) return
            try {
                val items = if (deferBusy) {
                    readAfterBusy(wanted) { scopedItems(vaultId, query) } ?: return
                } else scopedItems(vaultId, query)
                update { if (wanted(it)) it.copy(items = items, itemsLoading = false) else it }
            } catch (failure: ObsidianException) {
                update {
                    if (wanted(it)) {
                        it.copy(itemsLoading = false, error = message(failure), errorField = null)
                    } else it
                }
            }
        }

        fun beginSync(serverUrl: String?): Long? = synchronized(gate) {
            if (era != generation || holder != era) return null
            val current = state.value
            when (current.route) {
                Route.LIST, Route.EDIT, Route.SETTINGS, Route.DEVICE_UNLOCK, Route.DEVICES -> Unit
                else -> return null
            }
            if (current.syncing && serverUrl == null) return null
            state.update {
                if (serverUrl == null) it.copy(syncing = true)
                else it.copy(syncing = true, error = null, errorField = null)
            }
            ++syncRequest
        }

        fun isCurrentSync(request: Long): Boolean = synchronized(gate) {
            era == generation && request == syncRequest
        }

        fun updateSyncLink(
            request: Long,
            link: Pair<String, String>?,
            change: (VaultUiState) -> VaultUiState,
        ): Boolean = synchronized(gate) {
            if (!isCurrentSync(request)) return false
            setSyncLink(link, change)
            true
        }

        fun update(change: (VaultUiState) -> VaultUiState): Boolean = synchronized(gate) {
            if (!isCurrent()) return false
            state.update(change)
            true
        }

        fun claim(recoveryKey: ByteArray? = null): Boolean = synchronized(gate) {
            openedSession = true
            if (era != generation) return false
            holder = era
            forgetRecoveryKey()
            openedWith = recoveryKey
            true
        }

        fun openedWith(): ByteArray? = synchronized(gate) {
            openedWith?.takeIf { era == generation }?.copyOf()
        }

        fun release() = synchronized(gate) {
            if (!openedSession || era == generation || holder == generation || session.isLocked()) return@synchronized
            session.lock()
        }
    }

    private fun message(failure: ObsidianException): String = when (failure) {
        is ObsidianException.DeviceKey -> deviceKeyMessage(failure.reason)
        is ObsidianException.WrongCredential -> "That password did not unlock this vault." +
            if (state.value.recoveryOffered) {
                " If you have forgotten it, use your Recovery Key."
            } else {
                ""
            }
        is ObsidianException.PasswordTooWeak -> "This password is too weak to protect a vault."
        is ObsidianException.InvalidInput -> "Check the values you entered."
        is ObsidianException.Locked -> "This vault is locked."
        is ObsidianException.Busy -> "This vault is busy. Try again."
        else -> "Obsidian could not finish that. Try again."
    }

    private fun deviceKeyMessage(reason: DeviceKeyException): String = when (reason) {
        is DeviceKeyException.Cancelled -> "Unlock with your master password, or try again."
        is DeviceKeyException.Unavailable -> "This device's keystore is unavailable."
        else -> "This device's keystore refused the operation."
    }

    private fun enrolmentMessage(refused: Exception): String =
        when (val reason = (refused as? ObsidianException.DeviceKey)?.reason ?: refused) {
            is UnacceptedProtection -> "Device unlock is not available on this device."
            is ObsidianException.WrongCredential -> WRONG_MASTER_PASSWORD
            is ObsidianException -> message(reason)
            is DeviceKeyException.Cancelled -> NOT_CONFIRMED
            is DeviceKeyException.Unavailable ->
                "Device unlock was not turned on. This device's keystore is unavailable."
            else -> "Device unlock was not turned on. This device's keystore refused the key."
        }

    private fun removalMessage(refused: Exception): String =
        if (refused is ObsidianException.WrongCredential) {
            WRONG_MASTER_PASSWORD
        } else {
            "Device unlock was not turned off. Try again."
        }

    private fun recoveryKeyMessage(refused: ObsidianException): String? = when (refused) {
        is ObsidianException.RecoveryKeyMistyped, is ObsidianException.InvalidInput -> MISTYPED_RECOVERY_KEY
        is ObsidianException.WrongCredential ->
            "This looks like a valid Recovery Key, but it does not open this vault. Use the one " +
                "you saved for the vault on this device."
        else -> null
    }

    private fun backupKeyMessage(refused: ObsidianException): String? = when (refused) {
        is ObsidianException.RecoveryKeyMistyped -> MISTYPED_RECOVERY_KEY
        is ObsidianException.BackupUnopened, is ObsidianException.BackupPasswordOnly ->
            "This Recovery Key does not open the backup, or the file was changed."
        else -> null
    }

    private fun newPasswordMessage(refused: Exception): String =
        if ((refused as? ObsidianException.DeviceKey)?.reason is DeviceKeyException.Cancelled) {
            NEW_PASSWORD_NOT_CONFIRMED
        } else {
            "Your master password was not changed. Try again."
        }

    private companion object {
        val SETTING_A_PASSWORD = setOf(Route.CREATE, Route.NEW_PASSWORD)
        val OUTLIVES_LOCK = setOf(BackupStep.CHOOSING, BackupStep.WRITING)
        val LOCKED_AFTER_RESTART = setOf(Route.LOADING, Route.UNLOCK)
        val CHOOSES_FILE = setOf(RestoreStep.FILE, RestoreStep.KEY)
        const val LAST_FOUR = 4
        const val FORBIDDEN: UShort = 403u
        const val HOLD_RESTORE_MILLIS = 300_000L
        const val MISTYPED_RECOVERY_KEY = "This Recovery Key has a mistyped character. Compare each " +
            "group with the copy you saved."
        const val WRONG_MASTER_PASSWORD = "That is not the master password for this vault."
        const val NEW_PASSWORD_NOT_CONFIRMED = "Your master password was not changed. Confirm with " +
            "your fingerprint, face or screen lock to save it."
        const val NAME_TOO_LONG = "This name is too long. Use a shorter one."
        const val VAULT_DELETED = "This vault was deleted."
        const val NOT_CONFIRMED = "Device unlock was not turned on. Android did not confirm your " +
            "fingerprint, face or screen lock."
        const val CREATED_WITHOUT_DEVICE_UNLOCK = "Device unlock was not turned on. Your vault was " +
            "created and your master password unlocks it. You can turn it on later in Settings."
        const val SCREEN_LOCK_REMOVED = "Device unlock was turned off because this device's screen " +
            "lock was removed. You can turn it on again in Settings."
        const val DEVICE_KEY_OUTDATED = "Device unlock was turned off because Obsidian now asks " +
            "for your fingerprint, face or screen lock every time it uses the device key. You can " +
            "turn it on again in Settings."
        const val SCREEN_LOCK_CHANGED = "Device unlock was turned off because this device's screen " +
            "lock or biometrics changed. You can turn it on again in Settings."
    }
}
