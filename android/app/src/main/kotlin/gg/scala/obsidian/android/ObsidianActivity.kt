package gg.scala.obsidian.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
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
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.VaultActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.VaultSession
import java.time.Instant
import java.time.ZoneId

private const val STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG
private const val AUTHENTICATORS = STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL

/**
 * @author Luna
 * @date 2026-12-11
 */
class ObsidianActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val clipboard = SensitiveClipboard.of(applicationContext)
        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(
                session = VaultSession.open(applicationContext),
                biometricsReady = { canAuthenticate() },
                copyToClipboard = clipboard::copy,
                strongBiometrics = { canAuthenticate(STRONG) },
            ) as T
        }
        setContent {
            val model: VaultViewModel = viewModel(factory = factory)
            val state by model.ui.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { model.start() }
            LifecycleEventEffect(Lifecycle.Event.ON_START) { model.systemAuthFinished() }
            LifecycleEventEffect(Lifecycle.Event.ON_STOP) { model.leftForeground() }
            LockOnScreenOff(model)
            ObsidianTheme {
                ObsidianApp(
                    state = state,
                    actions = actions(model, clipboard),
                    now = Instant.now(),
                    zone = ZoneId.systemDefault(),
                    modifier = Modifier
                        .fillMaxSize()
                        .background(colors.bgSurface)
                        .padding(WindowInsets.safeDrawing.asPaddingValues())
                        .consumeWindowInsets(WindowInsets.safeDrawing),
                )
            }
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

    private fun canAuthenticate(authenticators: Int = AUTHENTICATORS): Boolean =
        BiometricManager.from(this).canAuthenticate(authenticators) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun actions(model: VaultViewModel, clipboard: SensitiveClipboard) = VaultActions(
        password = model::password,
        repeat = model::repeat,
        toggleReveal = model::toggleReveal,
        deviceUnlock = model::deviceUnlock,
        createVault = { createVault(model) },
        copyRecoveryKey = {
            clipboard.copy("Recovery Key", model.ui.value.recoveryKey.toByteArray())
        },
        recoveryKeySaved = model::recoveryKeySaved,
        unlock = model::unlockWithPassword,
        useRecoveryKey = model::useRecoveryKey,
        useMasterPassword = model::useMasterPassword,
        recoveryKey = model::recoveryKey,
        unlockWithRecoveryKey = model::unlockWithRecoveryKey,
        setNewPassword = { setNewPassword(model) },
        skipNewPassword = model::skipNewPassword,
        biometricUnlock = {
            model.systemAuthStarted()
            prompt("Unlock Obsidian", "Uses a key held in this device's keystore.") { confirmed ->
                model.systemAuthFinished()
                if (confirmed) model.unlockWithDeviceKey()
            }
        },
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
        clearCopied = model::clearCopied,
        clearNotice = model::clearNotice,
        dismissDeviceUnlockOff = model::dismissDeviceUnlockOff,
        openGenerator = model::openGenerator,
        closeGenerator = model::closeGenerator,
        regenerate = model::regenerate,
        toggleGeneratedReveal = model::toggleGeneratedReveal,
        copyGenerated = model::copyGenerated,
        useGenerated = model::useGenerated,
        openSettings = model::openSettings,
        closeSettings = model::closeSettings,
        askToChangeDeviceUnlock = model::askToChangeDeviceUnlock,
        leaveDeviceUnlock = model::leaveDeviceUnlock,
        turnOnDeviceUnlock = { promptToTurnOn(model.untilLocked(model::turnOnDeviceUnlock)) },
        turnOffDeviceUnlock = model::turnOffDeviceUnlock,
        lock = model::lock,
    )

    private fun createVault(model: VaultViewModel) {
        if (!model.ui.value.deviceUnlock) {
            model.createVault()
        } else if (model.newPasswordAccepted()) {
            promptToTurnOn(model.untilLocked(model::createVault))
        }
    }

    private fun setNewPassword(model: VaultViewModel) {
        if (model.ui.value.protection == null) {
            model.setNewPassword()
        } else if (model.newPasswordAccepted()) {
            confirm("Set a new master password", model.untilLocked(model::setNewPassword))
        }
    }

    private fun promptToTurnOn(ended: (Boolean) -> Unit) = confirm("Turn on device unlock", ended)

    private fun confirm(title: String, ended: (Boolean) -> Unit) = prompt(
        title = title,
        subtitle = "Confirm with your fingerprint, face or screen lock.",
        ended = ended,
    )

    private fun prompt(title: String, subtitle: String, ended: (Boolean) -> Unit) = BiometricPrompt(
        this,
        ContextCompat.getMainExecutor(this),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(
                result: BiometricPrompt.AuthenticationResult,
            ) = ended(true)

            override fun onAuthenticationError(code: Int, message: CharSequence) = ended(false)
        },
    ).authenticate(
        BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(AUTHENTICATORS)
            .build(),
    )
}
