package gg.scala.obsidian.android.ui

import android.app.Activity
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import gg.scala.obsidian.android.ui.brand.Folds
import gg.scala.obsidian.android.ui.screen.WelcomeScreen
import gg.scala.obsidian.android.ui.screen.itemsBackLabel
import gg.scala.obsidian.android.ui.screen.loginTitle
import gg.scala.obsidian.android.ui.screen.wideWindow
import gg.scala.obsidian.android.ui.theme.LocalDarkTheme
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.GeneratorOptions
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.RestoreStep
import gg.scala.obsidian.android.password
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.DiscardGuard
import gg.scala.obsidian.android.ui.component.Toast
import gg.scala.obsidian.android.ui.component.VerticalRule
import gg.scala.obsidian.android.ui.screen.ChangeDeviceUnlockScreen
import gg.scala.obsidian.android.ui.screen.CreateVaultScreen
import gg.scala.obsidian.android.ui.screen.EditLoginScreen
import gg.scala.obsidian.android.ui.screen.GeneratorScreen
import gg.scala.obsidian.android.ui.screen.ItemDetailScreen
import gg.scala.obsidian.android.ui.screen.NameScreen
import gg.scala.obsidian.android.ui.screen.NewPasswordScreen
import gg.scala.obsidian.android.ui.screen.PasswordFindings
import gg.scala.obsidian.android.ui.screen.RecoveryKeyScreen
import gg.scala.obsidian.android.ui.screen.RecoveryUnlockScreen
import gg.scala.obsidian.android.ui.screen.RestoreBackupScreen
import gg.scala.obsidian.android.ui.screen.SaveBackupScreen
import gg.scala.obsidian.android.ui.screen.SecurityCheckScreen
import gg.scala.obsidian.android.ui.screen.SettingsScreen
import gg.scala.obsidian.android.ui.screen.UnlockScreen
import gg.scala.obsidian.android.ui.screen.VaultListScreen
import gg.scala.obsidian.android.ui.screen.actionBarHeight
import gg.scala.obsidian.android.ui.screen.devices.DevicesActions
import gg.scala.obsidian.android.ui.screen.devices.DevicesScreen
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.VaultIcon
import kotlinx.coroutines.delay
import java.time.ZoneId

private const val NOTICE_MILLIS = 4_000L

private const val PHONE_FOLDS_WIDTH = 1.48f
private const val PHONE_FOLDS_HEIGHT = 0.32f
private const val WIDE_FOLDS_WIDTH = 0.52f
private const val WIDE_FOLDS_HEIGHT = 0.6f
private const val UNLOCK_FOLDS_WIDTH = 1.56f
private const val UNLOCK_FOLDS_START = -0.0392f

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
    val selectVault: (String?) -> Unit,
    val search: (String) -> Unit,
    val open: (ItemSummary) -> Unit,
    val openSecurity: () -> Unit,
    val closeSecurity: () -> Unit,
    val checkBreaches: (BreachPlanView) -> Unit,
    val turnOffBreaches: (BreachPlanView) -> Unit,
    val openFinding: (SecurityEntryView) -> Unit,
    val toggleFinding: (SecurityFindingView) -> Unit,
    val closeDetail: () -> Unit,
    val newLogin: () -> Unit,
    val editDetail: (ItemSummary) -> Unit,
    val changeDraft: ((LoginDraft) -> LoginDraft) -> Unit,
    val cancelDraft: () -> Unit,
    val saveDraft: () -> Unit,
    val reveal: (String) -> Unit,
    val copy: (String, String, ItemSummary) -> Unit,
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
    val openGenerator: () -> Unit = {},
    val closeGenerator: () -> Unit = {},
    val regenerate: ((GeneratorOptions) -> GeneratorOptions) -> Unit = {},
    val toggleGeneratedReveal: () -> Unit = {},
    val useGenerated: () -> Unit = {},
    val startCreate: () -> Unit = {},
    val backToWelcome: () -> Unit = {},
    val openBackup: () -> Unit = {},
    val leaveBackup: () -> Unit = {},
    val makeBackup: () -> Unit = {},
    val showBackupKit: () -> Unit = {},
    val openRestore: () -> Unit = {},
    val leaveRestore: () -> Unit = {},
    val chooseRestoreFile: () -> Unit = {},
    val openRestoreFile: () -> Unit = {},
    val addRestored: () -> Unit = {},
    val finishRestore: () -> Unit = {},
    val syncNow: () -> Unit = {},
    val copyPassword: (ItemSummary) -> Unit = {},
    val renameVault: () -> Unit = {},
    val changeAccountName: () -> Unit = {},
    val typeName: (String) -> Unit = {},
    val chooseVaultIcon: (VaultIcon) -> Unit = {},
    val saveName: () -> Unit = {},
    val leaveName: () -> Unit = {},
    val devices: DevicesActions = DevicesActions(),
)

@Composable
fun ObsidianApp(
    state: VaultUiState,
    actions: VaultActions,
    zone: ZoneId,
    modifier: Modifier = Modifier,
    insets: WindowInsets? = null,
) = NoPersonalisedLearning {
    val onFolds = state.route == Route.WELCOME || state.route == Route.UNLOCK
    val wide = wideWindow()
    val keyboard = keyboardShare()
    val folds = { if (onFolds) 1f - keyboard() else 0f }
    LightSystemBars(status = folds() < 0.5f && !LocalDarkTheme.current, navigation = !LocalDarkTheme.current)
    Box(modifier.fillMaxSize().background(colors.bgSurface)) {
        if (onFolds) {
            FoldsLayer(wide, unlock = state.route == Route.UNLOCK, Modifier.graphicsLayer { alpha = folds() })
        }
        BoxWithConstraints(
            Modifier
                .fillMaxSize()
                .then(if (insets == null) Modifier else Modifier.windowInsetsPadding(insets)),
        ) {
            VaultContent(state, actions, zone, compact = maxWidth < Sizes.twoPaneFrom)
        }
    }
}

@Composable
private fun LightSystemBars(status: Boolean, navigation: Boolean) {
    val view = LocalView.current
    SideEffect {
        val window = (view.context as? Activity)?.window ?: return@SideEffect
        WindowCompat.getInsetsController(window, view).run {
            isAppearanceLightStatusBars = status
            isAppearanceLightNavigationBars = navigation
        }
    }
}

@Composable
private fun FoldsLayer(
    wide: Boolean,
    unlock: Boolean,
    modifier: Modifier = Modifier,
) = BoxWithConstraints(modifier.fillMaxSize()) {
    Folds(
        Modifier
            .wrapContentSize(Alignment.TopStart, unbounded = true)
            .offset(x = if (unlock) maxWidth * UNLOCK_FOLDS_START else 0.dp)
            .size(
                maxWidth * (if (unlock) UNLOCK_FOLDS_WIDTH else PHONE_FOLDS_WIDTH),
                maxHeight * PHONE_FOLDS_HEIGHT,
            ),
    )
    if (wide && !unlock) {
        Folds(
            Modifier
                .fillMaxWidth(WIDE_FOLDS_WIDTH)
                .fillMaxHeight(WIDE_FOLDS_HEIGHT)
                .align(Alignment.BottomEnd)
                .rotate(180f),
        )
    }
}

@Composable
private fun VaultContent(
    state: VaultUiState,
    actions: VaultActions,
    zone: ZoneId,
    compact: Boolean,
) {
    val unlocked = when (state.route) {
        Route.LIST, Route.EDIT, Route.SETTINGS, Route.DEVICE_UNLOCK,
        Route.BACKUP, Route.RESTORE, Route.NAME, Route.DEVICES -> true
        else -> false
    }
    val listState = key(unlocked, state.selectedVaultId) { rememberLazyListState() }
    var maintenanceShown by remember(unlocked) { mutableStateOf<Long?>(null) }
    val maintenanceToAnnounce = state.maintenanceEntry?.takeUnless { it == maintenanceShown }
    var settingsCaller by remember { mutableStateOf<Route?>(null) }
    LaunchedEffect(state.route) { if (state.route != Route.SETTINGS) settingsCaller = state.route }
    val alert = state.error.takeIf { state.errorField == null && !inline(state.route) }
    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (state.route) {
                Route.LOADING -> Unit
                Route.WELCOME -> {
                    SecureScreen()
                    Pane(Sizes.formPane) { WelcomeScreen(onCreate = actions.startCreate) }
                }
                Route.CREATE -> {
                    SecureScreen()
                    BackHandler(onBack = actions.backToWelcome)
                    Pane(Sizes.formPane) {
                        CreateVaultScreen(
                            state = state,
                            onPassword = actions.password,
                            onRepeat = actions.repeat,
                            onToggleReveal = actions.toggleReveal,
                            onDeviceUnlock = actions.deviceUnlock,
                            onCreate = actions.createVault,
                            onBack = actions.backToWelcome,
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
                Route.SETTINGS -> {
                    SecureScreen()
                    BackHandler { actions.closeSettings() }
                    SettingsScreen(
                        state = state,
                        onBack = actions.closeSettings,
                        onSecurity = {
                            if (!state.busy) {
                                actions.closeSettings()
                                actions.openSecurity()
                            }
                        },
                        onLock = actions.lock,
                        onChangeDeviceUnlock = actions.askToChangeDeviceUnlock,
                        onBackup = actions.openBackup,
                        onRestore = actions.openRestore,
                        onName = actions.changeAccountName,
                        onDevices = actions.devices.open,
                        returnedFrom = settingsCaller,
                        onSync = actions.syncNow,
                        maintenanceToAnnounce = maintenanceToAnnounce,
                        onMaintenanceShown = { maintenanceShown = it },
                    )
                }
                Route.NAME -> {
                    SecureScreen()
                    BackHandler(onBack = actions.leaveName)
                    val draft = state.nameDraft
                    if (draft != null) {
                        NameScreen(
                            draft = draft,
                            canSave = state.canSaveName,
                            removesName = state.removesName,
                            onName = actions.typeName,
                            onIcon = actions.chooseVaultIcon,
                            onSave = actions.saveName,
                            onCancel = actions.leaveName,
                        )
                    }
                }
                Route.DEVICES -> {
                    SecureScreen()
                    BackHandler(onBack = actions.devices.leave)
                    val shown = state.devices
                    if (shown != null) {
                        DevicesScreen(
                            state = state,
                            shown = shown,
                            actions = actions.devices,
                            onPassword = actions.password,
                            onToggleReveal = actions.toggleReveal,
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
                Route.BACKUP -> {
                    SecureScreen()
                    BackHandler(onBack = actions.leaveBackup)
                    val backup = state.backup
                    if (backup != null) {
                        Pane(Sizes.formPane) {
                            SaveBackupScreen(
                                state = backup,
                                onBack = actions.leaveBackup,
                                onSave = actions.makeBackup,
                                onShowKit = actions.showBackupKit,
                            )
                        }
                    }
                }
                Route.RESTORE -> {
                    SecureScreen()
                    val restore = state.restore
                    val leave = if (restore?.step == RestoreStep.DONE) actions.finishRestore else actions.leaveRestore
                    BackHandler(onBack = leave)
                    if (restore != null) {
                        Pane(Sizes.formPane) {
                            RestoreBackupScreen(
                                state = state,
                                restore = restore,
                                zone = zone,
                                onBack = leave,
                                onChoose = actions.chooseRestoreFile,
                                onRecoveryKey = actions.recoveryKey,
                                onOpen = actions.openRestoreFile,
                                onAdd = actions.addRestored,
                            )
                        }
                    }
                }
                Route.LIST, Route.EDIT -> {
                    SecureScreen()
                    if (state.securityOpen) {
                        BackHandler(onBack = actions.closeSecurity)
                        VaultPanes(state, actions, zone, rememberLazyListState(), twoPane = !compact)
                    } else {
                        VaultPanes(
                            state, actions, zone, listState, twoPane = !compact,
                            maintenanceToAnnounce = maintenanceToAnnounce,
                            onMaintenanceShown = { maintenanceShown = it },
                        )
                    }
                }
            }
            if (alert == null) {
                val actionBar = state.route == Route.LIST || state.route == Route.EDIT
                Toast(
                    message = state.notice,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = if (actionBar) actionBarHeight() else 0.dp),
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
    route == Route.UNLOCK || route == Route.DEVICE_UNLOCK || route == Route.DEVICES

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
        error = true,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
    )
}

@Composable
private fun VaultPanes(
    state: VaultUiState,
    actions: VaultActions,
    zone: ZoneId,
    listState: LazyListState,
    twoPane: Boolean,
    maintenanceToAnnounce: Long? = null,
    onMaintenanceShown: (Long) -> Unit = {},
) {
    val draft = state.draft
    val generator = state.generator.takeIf { draft != null }
    val editorState = key(draft != null) { rememberSaveableStateHolder() }
    var returnToPassword by remember(draft != null) { mutableStateOf(false) }
    val focus = LocalFocusManager.current
    var discardAction by remember(draft != null) { mutableStateOf<(() -> Unit)?>(null) }
    val leaveEditor: (() -> Unit) -> Unit = { next ->
        if (generator != null) actions.closeGenerator()
        if (draft == null) {
            next()
        } else if (!state.draftSaving && discardAction == null) {
            if (state.draftDirty) {
                discardAction = next
            } else {
                actions.cancelDraft()
                next()
            }
        }
    }
    val cancel = { leaveEditor {} }
    if (draft != null) {
        BackHandler(onBack = if (generator != null) actions.closeGenerator else cancel)
        discardAction?.let { next ->
            DiscardGuard(
                isNew = draft.isNew,
                onKeepEditing = { discardAction = null },
                onDiscard = {
                    discardAction = null
                    actions.cancelDraft()
                    next()
                },
            )
        }
    }
    val editor = @Composable { current: LoginDraft ->
        if (generator != null) {
            GeneratorScreen(
                state = generator,
                back = loginTitle(current.isNew),
                wide = twoPane,
                onBack = actions.closeGenerator,
                onChange = actions.regenerate,
                onReveal = actions.toggleGeneratedReveal,
                onUse = actions.useGenerated,
            )
        } else {
            editorState.SaveableStateProvider("edit-login") {
                EditLoginScreen(
                    draft = current,
                    titleError = state.error.takeIf { state.errorField == Field.TITLE },
                    busy = state.draftSaving || (!twoPane && state.busy),
                    onChange = actions.changeDraft,
                    onCancel = cancel,
                    onSave = actions.saveDraft,
                    wide = twoPane,
                    onGenerate = {
                        focus.clearFocus()
                        returnToPassword = true
                        actions.openGenerator()
                    },
                    restorePasswordFocus = returnToPassword,
                    onPasswordFocusRestored = { returnToPassword = false },
                    shownPassword = state.revealedValue.takeIf { current.keepPassword },
                    revealStartedAtNanos = state.revealStartedAtNanos.takeIf { current.keepPassword },
                    onRevealSaved = { actions.reveal("password") },
                )
            }
        }
    }
    val list = @Composable { modifier: Modifier ->
        if (state.securityOpen) {
            SecurityCheckScreen(
                state = state,
                onBack = { leaveEditor(actions.closeSecurity) },
                onRetry = actions.openSecurity,
                onCheck = actions.checkBreaches,
                onTurnOff = actions.turnOffBreaches,
                zone = zone,
                onLock = actions.lock,
                onOpen = { entry -> leaveEditor { actions.openFinding(entry) } },
                modifier = modifier,
                listState = listState,
            )
        } else VaultListScreen(
            state = state,
            onSelectVault = { id -> leaveEditor { actions.selectVault(id) } },
            onSearch = actions.search,
            onOpen = { item -> leaveEditor { actions.open(item) } },
            onCopyPassword = actions.copyPassword,
            onCopyShown = actions.clearCopied,
            onNewLogin = {
                if (!twoPane || draft != null || !state.busy) leaveEditor(actions.newLogin)
            },
            onSecurity = { leaveEditor(actions.openSecurity) },
            onSettings = { leaveEditor(actions.openSettings) },
            onRenameVault = { leaveEditor(actions.renameVault) },
            onLock = actions.lock,
            onDismissDeviceUnlockOff = actions.dismissDeviceUnlockOff,
            wide = twoPane,
            modifier = modifier,
            listState = listState,
            maintenanceToAnnounce = maintenanceToAnnounce,
            onMaintenanceShown = onMaintenanceShown,
        )
    }
    val detail = @Composable { modifier: Modifier, onBack: (() -> Unit)? ->
        val item = state.detail?.summary
        ItemDetailScreen(
            view = state.detail,
            revealedField = state.revealedField,
            revealedValue = state.revealedValue,
            revealStartedAtNanos = state.revealStartedAtNanos,
            expiredReveal = state.expiredReveal,
            copied = state.copied,
            wide = twoPane,
            vault = state.vaults.firstOrNull { it.id == item?.vaultId },
            back = if (state.securityOpen) "Security check" else state.itemsBackLabel,
            onBack = onBack,
            onEdit = if (item != null && state.canEditDetail) {
                { actions.editDetail(item) }
            } else null,
            busy = state.busy || state.detailLoading || (state.securityOpen && state.securityLoading),
            actionsAvailable = !state.securityOpen || state.securityEntry != null,
            findings = if (state.securityOpen) {
                { PasswordFindings(state, actions.toggleFinding) }
            } else null,
            onReveal = actions.reveal,
            onCopy = { name, label -> if (item != null) actions.copy(name, label, item) },
            onCopyShown = actions.clearCopied,
            modifier = modifier,
        )
    }
    if (twoPane) {
        if (state.securityOpen) {
            val first = state.report?.entries?.firstOrNull()
            LaunchedEffect(first, draft == null, state.detail == null, state.securityBusy, state.error) {
                if (draft == null && state.detail == null && !state.detailLoading && first != null &&
                    !state.securityBusy && state.error == null
                ) {
                    actions.openFinding(first)
                }
            }
        }
    }
    if (!twoPane && draft == null && state.detail != null) {
        BackHandler { actions.closeDetail() }
    }
    Row(modifier = Modifier.fillMaxSize()) {
        if (twoPane) {
            list(Modifier.width(Sizes.listPane).fillMaxHeight().semantics { isTraversalGroup = true })
            VerticalRule(modifier = Modifier.fillMaxHeight())
        } else if (draft == null && state.detail == null) {
            list(Modifier.fillMaxSize())
        }
        if (twoPane || draft != null || state.detail != null) {
            Box(modifier = Modifier.weight(1f).fillMaxHeight().semantics { isTraversalGroup = true }) {
                if (draft != null) {
                    editor(draft)
                } else {
                    detail(Modifier.fillMaxSize(), if (twoPane) null else actions.closeDetail)
                }
            }
        }
    }
}
