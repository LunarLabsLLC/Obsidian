package gg.scala.obsidian.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.VerticalRule
import gg.scala.obsidian.android.ui.screen.CreateVaultScreen
import gg.scala.obsidian.android.ui.screen.EditLoginScreen
import gg.scala.obsidian.android.ui.screen.ItemDetailScreen
import gg.scala.obsidian.android.ui.screen.RecoveryKeyScreen
import gg.scala.obsidian.android.ui.screen.UnlockScreen
import gg.scala.obsidian.android.ui.screen.VaultListScreen
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.ItemSummary
import java.time.Instant
import java.time.ZoneId

/**
 * @author Luna
 * @date 2026-12-11
 */
class VaultActions(
    val password: (String) -> Unit,
    val repeat: (String) -> Unit,
    val toggleReveal: () -> Unit,
    val createVault: () -> Unit,
    val copyRecoveryKey: () -> Unit,
    val recoveryKeySaved: () -> Unit,
    val unlock: () -> Unit,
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
    Box(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
        when (state.route) {
            Route.LOADING -> Unit
            Route.CREATE -> {
                SecureScreen()
                CreateVaultScreen(
                    state = state,
                    onPassword = actions.password,
                    onRepeat = actions.repeat,
                    onToggleReveal = actions.toggleReveal,
                    onCreate = actions.createVault,
                )
            }
            Route.RECOVERY_KEY -> {
                SecureScreen()
                RecoveryKeyScreen(
                    recoveryKey = state.recoveryKey,
                    onCopy = actions.copyRecoveryKey,
                    onSaved = actions.recoveryKeySaved,
                )
            }
            Route.UNLOCK -> {
                SecureScreen()
                UnlockScreen(
                    state = state,
                    onPassword = actions.password,
                    onToggleReveal = actions.toggleReveal,
                    onUnlock = actions.unlock,
                    onBiometricUnlock = actions.biometricUnlock,
                )
            }
            Route.EDIT -> {
                SecureScreen()
                state.draft?.let { draft ->
                    EditLoginScreen(
                        draft = draft,
                        error = state.error,
                        busy = state.busy,
                        onChange = actions.changeDraft,
                        onCancel = actions.cancelDraft,
                        onSave = actions.saveDraft,
                    )
                }
            }
            Route.LIST -> {
                SecureScreen()
                VaultPanes(state = state, actions = actions, now = now, zone = zone)
            }
        }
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
            onLock = actions.lock,
            modifier = modifier,
        )
    }
    val detail = @Composable { modifier: Modifier, onBack: (() -> Unit)? ->
        ItemDetailScreen(
            view = state.detail,
            notice = state.notice,
            revealedField = state.revealedField,
            revealedValue = state.revealedValue,
            zone = zone,
            onBack = onBack,
            onEdit = actions.editDetail,
            onReveal = actions.reveal,
            onCopy = actions.copy,
            modifier = modifier,
        )
    }
    if (twoPane) {
        Row(modifier = Modifier.fillMaxSize()) {
            list(Modifier.width(Sizes.listPane).fillMaxHeight())
            VerticalRule(modifier = Modifier.fillMaxHeight())
            detail(Modifier.weight(1f).fillMaxHeight(), null)
        }
    } else if (state.detail != null) {
        detail(Modifier.fillMaxSize(), actions.closeDetail)
    } else {
        list(Modifier.fillMaxSize())
    }
}
