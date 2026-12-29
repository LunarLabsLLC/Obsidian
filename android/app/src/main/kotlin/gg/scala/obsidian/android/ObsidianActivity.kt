package gg.scala.obsidian.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.android.backup.PickedBackupDocument
import gg.scala.obsidian.android.backup.backupFileName
import gg.scala.obsidian.android.backup.readBackup
import gg.scala.obsidian.android.devices.KIT_FILE_NAME
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.VaultActions
import gg.scala.obsidian.android.ui.screen.devices.DevicesActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.VaultSession
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZonedDateTime

private const val STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG
internal const val AUTHENTICATORS = STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL

/**
 * @author Luna
 * @date 2026-12-11
 */
class ObsidianActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        KeyPrompt.attach(this)
        val clipboard = SensitiveClipboard.of(applicationContext)
        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(
                session = VaultSession.open(applicationContext, KeyPrompt),
                biometricsReady = { canAuthenticate() },
                copyToClipboard = clipboard::copy,
                strongBiometrics = { canAuthenticate(STRONG) },
            ) as T
        }
        setContent {
            val model: VaultViewModel = viewModel(factory = factory)
            val state by model.ui.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { model.start() }
            LifecycleEventEffect(Lifecycle.Event.ON_START) {
                model.useDeviceName(deviceName(), ZonedDateTime.now().offset.totalSeconds)
            }
            LifecycleEventEffect(Lifecycle.Event.ON_STOP) { model.leftForeground() }
            LockOnScreenOff(model)
            PickBackupLocation(model, state.backup?.step)
            val chooseRestoreFile = restoreFilePicker(model)
            val saveKit = kitLocationPicker(model)
            ObsidianTheme {
                ObsidianApp(
                    state = state,
                    actions = actions(model, clipboard, chooseRestoreFile, saveKit),
                    zone = ZoneId.systemDefault(),
                    modifier = Modifier.fillMaxSize(),
                    insets = WindowInsets.safeDrawing,
                )
            }
        }
    }

    override fun onStop() {
        KeyPrompt.cancel()
        super.onStop()
    }

    override fun onDestroy() {
        KeyPrompt.detach(this)
        super.onDestroy()
    }

    @Composable
    private fun LockOnScreenOff(model: VaultViewModel) = DisposableEffect(model) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) = model.leftForeground()
        }
        ContextCompat.registerReceiver(
            this@ObsidianActivity,
            receiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        onDispose { unregisterReceiver(receiver) }
    }

    @Composable
    private fun PickBackupLocation(model: VaultViewModel, step: BackupStep?) {
        val picker = rememberLauncherForActivityResult(
            ActivityResultContracts.CreateDocument("application/octet-stream"),
        ) { uri ->
            model.backupLocationChosen(uri?.let { PickedBackupDocument(applicationContext.contentResolver, it) })
        }
        LaunchedEffect(step) {
            if (step == BackupStep.SEALED) {
                model.chooseBackupLocation { picker.launch(backupFileName(LocalDate.now())) }
            }
        }
    }

    @Composable
    private fun restoreFilePicker(model: VaultViewModel): () -> Unit {
        val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            model.restoreFileChosen(
                uri?.let { picked -> { readBackup(applicationContext.contentResolver, picked) } },
            )
        }
        return { model.chooseRestoreFile { picker.launch(arrayOf("*/*")) } }
    }

    @Composable
    private fun kitLocationPicker(model: VaultViewModel): () -> Unit {
        val picker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
            model.kitLocationChosen(uri?.let { PickedBackupDocument(applicationContext.contentResolver, it) })
        }
        return { model.chooseKitLocation { picker.launch(KIT_FILE_NAME) } }
    }

    private fun deviceName(): String =
        Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)?.ifBlank { null } ?: Build.MODEL

    private fun canAuthenticate(authenticators: Int = AUTHENTICATORS): Boolean =
        BiometricManager.from(this).canAuthenticate(authenticators) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun actions(
        model: VaultViewModel,
        clipboard: SensitiveClipboard,
        chooseRestoreFile: () -> Unit,
        saveKit: () -> Unit,
    ) = VaultActions(
        password = model::password,
        repeat = model::repeat,
        toggleReveal = model::toggleReveal,
        deviceUnlock = model::deviceUnlock,
        createVault = {
            KeyPrompt.ask(TURN_ON, KeyPrompt.CONFIRM_SUBTITLE)
            model.createVault()
        },
        copyRecoveryKey = {
            clipboard.copy("Recovery Key", model.ui.value.recoveryKey.toByteArray())
        },
        recoveryKeySaved = model::recoveryKeySaved,
        unlock = model::unlockWithPassword,
        useRecoveryKey = model::useRecoveryKey,
        useMasterPassword = model::useMasterPassword,
        recoveryKey = model::recoveryKey,
        unlockWithRecoveryKey = model::unlockWithRecoveryKey,
        setNewPassword = {
            KeyPrompt.ask("Set a new master password", KeyPrompt.CONFIRM_SUBTITLE)
            model.setNewPassword()
        },
        skipNewPassword = model::skipNewPassword,
        startCreate = model::startCreate,
        backToWelcome = model::backToWelcome,
        biometricUnlock = {
            KeyPrompt.ask(KeyPrompt.UNLOCK_TITLE, KeyPrompt.UNLOCK_SUBTITLE)
            model.unlockWithDeviceKey()
        },
        selectVault = model::selectVault,
        search = model::search,
        open = model::open,
        openSecurity = model::openSecurity,
        closeSecurity = model::closeSecurity,
        checkBreaches = model::checkBreaches,
        turnOffBreaches = model::turnOffBreaches,
        openFinding = model::openFinding,
        toggleFinding = model::toggleFinding,
        closeDetail = model::closeDetail,
        newLogin = model::newLogin,
        editDetail = model::editDetail,
        changeDraft = model::draft,
        cancelDraft = model::cancelDraft,
        saveDraft = model::saveDraft,
        reveal = model::reveal,
        copy = model::copy,
        copyPassword = model::copyPassword,
        clearCopied = model::clearCopied,
        clearNotice = model::clearNotice,
        dismissDeviceUnlockOff = model::dismissDeviceUnlockOff,
        openGenerator = model::openGenerator,
        closeGenerator = model::closeGenerator,
        regenerate = model::regenerate,
        toggleGeneratedReveal = model::toggleGeneratedReveal,
        useGenerated = model::useGenerated,
        openSettings = model::openSettings,
        closeSettings = model::closeSettings,
        syncNow = model::syncNow,
        renameVault = model::renameVault,
        changeAccountName = model::changeAccountName,
        typeName = model::typeName,
        chooseVaultIcon = model::chooseVaultIcon,
        saveName = model::saveName,
        leaveName = model::leaveName,
        askToChangeDeviceUnlock = model::askToChangeDeviceUnlock,
        leaveDeviceUnlock = model::leaveDeviceUnlock,
        turnOnDeviceUnlock = {
            KeyPrompt.ask(TURN_ON, KeyPrompt.CONFIRM_SUBTITLE)
            model.turnOnDeviceUnlock()
        },
        turnOffDeviceUnlock = model::turnOffDeviceUnlock,
        openBackup = model::openBackup,
        leaveBackup = model::leaveBackup,
        makeBackup = model::makeBackup,
        showBackupKit = model::showBackupKit,
        openRestore = model::openRestore,
        leaveRestore = model::leaveRestore,
        chooseRestoreFile = chooseRestoreFile,
        openRestoreFile = model::openRestoreFile,
        addRestored = model::addRestored,
        finishRestore = model::finishRestore,
        lock = model::lock,
        devices = DevicesActions(
            open = model::openDevices,
            leave = model::leaveDevices,
            recogniseDevice = model::recogniseDevice,
            askToRemove = model::askToRemoveDevice,
            remove = {
                KeyPrompt.ask("Remove device", KeyPrompt.CONFIRM_SUBTITLE)
                model.removeDevice()
            },
            endWarning = model::endDevicesWarning,
            replaceRecoveryKey = {
                KeyPrompt.ask("Get a new Recovery Key", KeyPrompt.CONFIRM_SUBTITLE)
                model.replaceRecoveryKey()
            },
            showNewKit = model::showNewKit,
            saveKit = saveKit,
            checkKit = model::checkKit,
            lastFour = model::lastFour,
            confirmKit = model::confirmKit,
        ),
    )

    private companion object {
        const val TURN_ON = "Turn on device unlock"
    }
}
