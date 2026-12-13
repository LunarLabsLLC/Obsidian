package gg.scala.obsidian.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.DiscardGuard
import gg.scala.obsidian.android.ui.component.Toast
import gg.scala.obsidian.android.ui.component.VerticalRule
import gg.scala.obsidian.android.ui.screen.ChangeDeviceUnlockScreen
import gg.scala.obsidian.android.ui.screen.CreateVaultScreen
import gg.scala.obsidian.android.ui.screen.EditLoginScreen
import gg.scala.obsidian.android.ui.screen.ItemDetailScreen
import gg.scala.obsidian.android.ui.screen.NewPasswordScreen
import gg.scala.obsidian.android.ui.screen.RecoveryKeyScreen
import gg.scala.obsidian.android.ui.screen.RecoveryUnlockScreen
import gg.scala.obsidian.android.ui.screen.SettingsScreen
import gg.scala.obsidian.android.ui.screen.UnlockScreen
import gg.scala.obsidian.android.ui.screen.VaultListScreen
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.ItemSummary
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.ZoneId

private const val NOTICE_MILLIS = 4_000L

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultActions(
    val password: (String) -> Unit,
    val repeat: (String) -> Unit,
    val toggleReveal: () -> Unit,
    val deviceUnlock: (Boolean) -> Unit,
    val createVault: () -> Unit,
    val copyRecoveryKey: () -> Unit,
    val recoveryKeySaved: () -> Unit,
    val unlock: () -> Unit,
    val useRecoveryKey: () -> Unit,
    val useMasterPassword: () -> Unit,
    val recoveryKey: (String) -> Unit,
    val unlockWithRecoveryKey: () -> Unit,
    val setNewPassword: () -> Unit,
    val skipNewPassword: () -> Unit,
    val biometricUnlock: () -> Unit,
    val search: (String) -> Unit,
    val open: (ItemSummary) -> Unit,
    val closeDetail: () -> Unit,
    val newLogin: () -> Unit,
    val editDetail: () -> Unit,
    val changeDraft: ((LoginDraft) -> LoginDraft) -> Unit,
    val cancelDraft: () -> Unit,
    val saveDraft: () -> Unit,
    val reveal: (String) -> Unit,
    val copy: (String, String) -> Unit,
    val clearCopied: () -> Unit,
    val clearNotice: () -> Unit,
    val dismissDeviceUnlockOff: () -> Unit,
    val openSettings: () -> Unit,
    val closeSettings: () -> Unit,
    val askToChangeDeviceUnlock: () -> Unit,
    val leaveDeviceUnlock: () -> Unit,
    val turnOnDeviceUnlock: () -> Unit,
    val turnOffDeviceUnlock: () -> Unit,
    val lock: () -> Unit,
)

@Composable
fun ObsidianApp(
    state: VaultUiState,
    actions: VaultActions,
    now: Instant,
    zone: ZoneId,
    modifier: Modifier = Modifier,
) = NoPersonalisedLearning {
    val alert = state.error.takeIf { state.errorField == null && !inline(state.route) }
    Column(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (state.route) {
                Route.LOADING -> Unit
                Route.CREATE -> {
                    SecureScreen()
                    Pane(Sizes.formPane) {
                        CreateVaultScreen(
                            state = state,
                            onPassword = actions.password,
                            onRepeat = actions.repeat,
                            onToggleReveal = actions.toggleReveal,
                            onDeviceUnlock = actions.deviceUnlock,
                            onCreate = actions.createVault,
                        )
                    }
                }
                Route.RECOVERY_KEY -> {
                    SecureScreen()
                    BackHandler {}
                    Pane(Sizes.keyPane) {
                        RecoveryKeyScreen(
                            recoveryKey = state.recoveryKey,
                            onCopy = actions.copyRecoveryKey,
                            onSaved = actions.recoveryKeySaved,
                            busy = state.busy,
                        )
                    }
                }
                Route.UNLOCK, Route.RECOVERY_UNLOCK -> {
                    SecureScreen()
                    UnlockSteps(state = state, actions = actions)
                }
                Route.NEW_PASSWORD -> {
                    SecureScreen()
                    BackHandler {}
                    Pane(Sizes.keyPane) {
                        NewPasswordScreen(
                            state = state,
                            onPassword = actions.password,
                            onRepeat = actions.repeat,
                            onToggleReveal = actions.toggleReveal,
                            onSave = actions.setNewPassword,
                            onSkip = actions.skipNewPassword,
                        )
                    }
                }
                Route.EDIT -> {
                    SecureScreen()
                    state.draft?.let { draft ->
                        EditPane(state = state, draft = draft, actions = actions)
                    }
                }
                Route.SETTINGS -> {
                    SecureScreen()
                    BackHandler { actions.closeSettings() }
                    Pane(Sizes.formPane) {
                        SettingsScreen(
                            state = state,
                            onBack = actions.closeSettings,
                            onChangeDeviceUnlock = actions.askToChangeDeviceUnlock,
                        )
                    }
                }
                Route.DEVICE_UNLOCK -> {
                    SecureScreen()
                    BackHandler { actions.leaveDeviceUnlock() }
                    Pane(Sizes.formPane) {
                        ChangeDeviceUnlockScreen(
                            state = state,
                            onBack = actions.leaveDeviceUnlock,
                            onPassword = actions.password,
                            onToggleReveal = actions.toggleReveal,
                            onTurnOn = actions.turnOnDeviceUnlock,
                            onTurnOff = actions.turnOffDeviceUnlock,
                        )
                    }
                }
                Route.LIST -> {
                    SecureScreen()
                    VaultPanes(state = state, actions = actions, now = now, zone = zone)
                }
            }
            if (alert == null) {
                Toast(
                    message = state.notice,
                    modifier = Modifier.align(Alignment.BottomCenter),
                )
            }
        }
        if (alert != null) Alert(alert)
    }
    LaunchedEffect(state.notice) {
        if (state.notice == null) return@LaunchedEffect
        delay(NOTICE_MILLIS)
        actions.clearNotice()
    }
}

private fun inline(route: Route): Boolean =
    route == Route.UNLOCK || route == Route.DEVICE_UNLOCK

@Composable
private fun UnlockSteps(state: VaultUiState, actions: VaultActions) {
    val password = remember { FocusRequester() }
    var returning by remember { mutableStateOf(false) }
    if (state.route == Route.RECOVERY_UNLOCK) {
        BackHandler { if (!state.busy) actions.useMasterPassword() }
        Pane(Sizes.keyPane) {
            RecoveryUnlockScreen(
                state = state,
                onRecoveryKey = actions.recoveryKey,
                onUnlock = actions.unlockWithRecoveryKey,
                onUseMasterPassword = actions.useMasterPassword,
            )
        }
        LaunchedEffect(Unit) { returning = true }
    } else {
        Pane(Sizes.formPane) {
            UnlockScreen(
                state = state,
                onPassword = actions.password,
                onToggleReveal = actions.toggleReveal,
                onUnlock = actions.unlock,
                onBiometricUnlock = actions.biometricUnlock,
                onUseRecoveryKey = actions.useRecoveryKey,
                onDismissDeviceUnlockOff = actions.dismissDeviceUnlockOff,
                passwordFocus = password,
            )
        }
        LaunchedEffect(Unit) { if (returning) password.requestFocus() }
    }
}

@Composable
private fun Pane(width: Dp, content: @Composable () -> Unit) = Box(
    modifier = Modifier.fillMaxSize(),
    contentAlignment = Alignment.TopCenter,
) {
    Box(modifier = Modifier.widthIn(max = width + Space.large * 2).fillMaxSize()) { content() }
}

@Composable
private fun Alert(message: String) = Box(
    modifier = Modifier.padding(horizontal = Space.medium, vertical = Space.small),
) {
    Banner(
        icon = R.drawable.ic_status_danger,
        value = message,
        foreground = colors.statusDangerFg,
        background = colors.statusDangerBg,
        border = colors.statusDangerBorder,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
    )
}

@Composable
private fun EditPane(state: VaultUiState, draft: LoginDraft, actions: VaultActions) {
    var guarded by remember { mutableStateOf(false) }
    val leave = { if (state.draftDirty) guarded = true else actions.cancelDraft() }
    BackHandler { leave() }
    EditLoginScreen(
        draft = draft,
        titleError = state.error.takeIf { state.errorField == Field.TITLE },
        busy = state.busy,
        onChange = actions.changeDraft,
        onCancel = leave,
        onSave = actions.saveDraft,
    )
    if (guarded) {
        DiscardGuard(
            isNew = draft.isNew,
            onKeepEditing = { guarded = false },
            onDiscard = {
                guarded = false
                actions.cancelDraft()
            },
        )
    }
}

@Composable
private fun VaultPanes(
    state: VaultUiState,
    actions: VaultActions,
    now: Instant,
    zone: ZoneId,
) = BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val twoPane = maxWidth >= Sizes.twoPaneFrom
    val list = @Composable { modifier: Modifier ->
        VaultListScreen(
            state = state,
            now = now,
            zone = zone,
            onSearch = actions.search,
            onOpen = actions.open,
            onNewLogin = actions.newLogin,
            onSettings = actions.openSettings,
            onLock = actions.lock,
            onDismissDeviceUnlockOff = actions.dismissDeviceUnlockOff,
            modifier = modifier,
        )
    }
    val detail = @Composable { modifier: Modifier, onBack: (() -> Unit)? ->
        ItemDetailScreen(
            view = state.detail,
            revealedField = state.revealedField,
            revealedValue = state.revealedValue,
            revealStartedAtNanos = state.revealStartedAtNanos,
            expiredReveal = state.expiredReveal,
            copied = state.copied,
            zone = zone,
            wide = twoPane,
            onBack = onBack,
            onEdit = actions.editDetail,
            onReveal = actions.reveal,
            onCopy = actions.copy,
            onCopyShown = actions.clearCopied,
            modifier = modifier,
        )
    }
    if (twoPane) {
        LaunchedEffect(state.items.firstOrNull()?.itemId, state.detail == null) {
            val first = state.items.firstOrNull()
            if (state.detail == null && first != null) actions.open(first)
        }
        Row(modifier = Modifier.fillMaxSize()) {
            list(Modifier.width(Sizes.listPane).fillMaxHeight())
            VerticalRule(modifier = Modifier.fillMaxHeight())
            detail(Modifier.weight(1f).fillMaxHeight(), null)
        }
    } else if (state.detail != null) {
        BackHandler { actions.closeDetail() }
        detail(Modifier.fillMaxSize(), actions.closeDetail)
    } else {
        list(Modifier.fillMaxSize())
    }
}
