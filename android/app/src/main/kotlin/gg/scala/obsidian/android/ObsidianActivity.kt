package gg.scala.obsidian.android

import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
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
import gg.scala.obsidian.android.signin.BrowserReturn
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.VaultActions
import gg.scala.obsidian.android.ui.screen.signin.SignInActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.VaultSession
import java.time.LocalDate
import java.time.ZoneId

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
                openBrowser = ::openBrowser,
            ) as T
        }
        setContent {
            val model: VaultViewModel = viewModel(factory = factory)
            val state by model.ui.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { model.start() }
            LifecycleEventEffect(Lifecycle.Event.ON_START) { model.cameForeground() }
            LifecycleEventEffect(Lifecycle.Event.ON_STOP) { model.leftForeground() }
            TakeBrowserReturn(model)
            LockOnScreenOff(model)
            PickBackupLocation(model, state.backup?.step)
            val chooseRestoreFile = restoreFilePicker(model)
            ObsidianTheme {
                ObsidianApp(
                    state = state,
                    actions = actions(model, clipboard, chooseRestoreFile),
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

    private fun openBrowser(url: String): Boolean = try {
        applicationContext.startActivity(
            Intent(Intent.ACTION_VIEW, url.toUri())
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        true
    } catch (_: ActivityNotFoundException) {
        false
    }

    @Composable
    private fun TakeBrowserReturn(model: VaultViewModel) {
        val waiting by BrowserReturn.waiting.collectAsState()
        LaunchedEffect(waiting) {
            BrowserReturn.take()?.let { model.browserReturned(it.toByteArray()) }
        }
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

    private fun canAuthenticate(authenticators: Int = AUTHENTICATORS): Boolean =
        BiometricManager.from(this).canAuthenticate(authenticators) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun actions(
        model: VaultViewModel,
        clipboard: SensitiveClipboard,
        chooseRestoreFile: () -> Unit,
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
        signIn = SignInActions(
            continueWithMoonstead = model::continueWithMoonstead,
            createAccount = model::createAccount,
            startLogIn = model::startLogIn,
            retryConnect = model::retryConnect,
            cancel = model::cancelSignIn,
            accountId = model::accountId,
            secretKey = model::secretKey,
            toggleSecretKey = model::toggleSecretKey,
            logIn = model::logIn,
            scanKit = model::scanKit,
            leaveScan = model::leaveScan,
            kitScanned = model::kitScanned,
            changeInstance = model::changeInstance,
            chooseSelfHosted = model::chooseSelfHosted,
            address = model::address,
            checkAddress = model::checkAddress,
            useInstance = model::useInstance,
            backToAddress = model::backToAddress,
            keepInstance = model::keepInstance,
        ),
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
    )

    private companion object {
        const val TURN_ON = "Turn on device unlock"
    }
}
