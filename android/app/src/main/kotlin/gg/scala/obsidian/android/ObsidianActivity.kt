package gg.scala.obsidian.android

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.VaultActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.VaultSession
import java.time.Instant
import java.time.ZoneId

private const val AUTHENTICATORS = BiometricManager.Authenticators.BIOMETRIC_STRONG or
    BiometricManager.Authenticators.DEVICE_CREDENTIAL

/**
 * @author Luna
 * @date 2026-12-11
 */
class ObsidianActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val session = VaultSession.open(applicationContext)
        val clipboard = SensitiveClipboard.of(applicationContext)
        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(
                session = session,
                biometricsReady = { canAuthenticate() },
                copyToClipboard = clipboard::copy,
            ) as T
        }
        setContent {
            val model: VaultViewModel = viewModel(factory = factory)
            val state by model.ui.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { model.start() }
            ObsidianTheme {
                ObsidianApp(
                    state = state,
                    actions = actions(model, clipboard),
                    now = Instant.now(),
                    zone = ZoneId.systemDefault(),
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(WindowInsets.safeDrawing.asPaddingValues())
                        .consumeWindowInsets(WindowInsets.safeDrawing),
                )
            }
        }
    }

    private fun canAuthenticate(): Boolean =
        BiometricManager.from(this).canAuthenticate(AUTHENTICATORS) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun actions(model: VaultViewModel, clipboard: SensitiveClipboard) = VaultActions(
        password = model::password,
        repeat = model::repeat,
        toggleReveal = model::toggleReveal,
        createVault = model::createVault,
        copyRecoveryKey = {
            clipboard.copy("Recovery Key", model.ui.value.recoveryKey.toByteArray())
        },
        recoveryKeySaved = model::recoveryKeySaved,
        unlock = model::unlockWithPassword,
        biometricUnlock = { promptThen(model::unlockWithDeviceKey) },
        search = model::search,
        open = model::open,
        closeDetail = model::closeDetail,
        newLogin = model::newLogin,
        editDetail = model::editDetail,
        changeDraft = model::draft,
        cancelDraft = model::cancelDraft,
        saveDraft = model::saveDraft,
        reveal = model::reveal,
        copy = model::copy,
        lock = model::lock,
    )

    private fun promptThen(unlocked: () -> Unit) {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult,
                ) = unlocked()
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock Obsidian")
                .setSubtitle("Your vault key is held in this device's keystore.")
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build(),
        )
    }
}
