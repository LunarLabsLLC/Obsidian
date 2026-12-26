package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.lerp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.brand.Wordmark
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.keyboardShare
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import kotlin.math.roundToInt

private const val TOP_SHARE = 0.28f
private val TOP_MAX = 240.dp
private val BOTTOM = 40.dp
private val KEYBOARD_PADLOCK = 64.dp
private val SHORT = 480.dp

private fun Modifier.collapse(share: Float): Modifier = layout { measurable, constraints ->
    val content = measurable.measure(constraints)
    layout(content.width, (content.height * (1f - share)).roundToInt()) { content.place(0, 0) }
}.alpha((1f - share * 2).coerceAtLeast(0f))

@Composable
fun UnlockScreen(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onUnlock: () -> Unit,
    onBiometricUnlock: () -> Unit,
    onUseRecoveryKey: () -> Unit,
    onDismissDeviceUnlockOff: () -> Unit,
    passwordFocus: FocusRequester = remember { FocusRequester() },
) = BoxWithConstraints(
    modifier = Modifier.fillMaxSize().semantics { paneTitle = "Unlock Obsidian" },
    contentAlignment = Alignment.TopCenter,
) {
    val unlock: () -> Unit = {
        if (state.password.isEmpty()) passwordFocus.requestFocus() else onUnlock()
    }
    val viewport = maxHeight
    val keyboard = keyboardShare()()
    val form = remember { BringIntoViewRequester() }
    val scroll = rememberScrollState()
    LaunchedEffect(keyboard == 1f, scroll.maxValue, state.error) { if (keyboard == 1f) form.bringIntoView() }
    val statusBar = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    val system = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val height = LocalConfiguration.current.screenHeightDp.dp
    val short = height < SHORT
    val compact = if (short) 1f else keyboard
    val top = ((height * TOP_SHARE).coerceAtMost(TOP_MAX) - statusBar).coerceAtLeast(Space.none)
    val bottom = (BOTTOM - system).coerceAtLeast(Space.none)
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .heightIn(min = viewport)
            .padding(start = Space.large, end = Space.large, top = lerp(top, Space.large, compact)),
        verticalArrangement = if (short) Arrangement.Bottom else Arrangement.SpaceBetween,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Padlock(lerp(Sizes.unlockPadlock, KEYBOARD_PADLOCK, compact))
            Spacer(Modifier.height(Space.roomy))
            Wordmark(Sizes.unlockWordmark)
            if (keyboard < 1f) {
                Label(
                    value = if (state.resuming) {
                        "Unlock to continue with the backup."
                    } else {
                        "This vault is on this device only."
                    },
                    modifier = Modifier.collapse(keyboard).padding(top = Space.medium),
                    style = text.support.copy(lineBreak = LineBreak.Heading),
                    color = colors.textSecondary,
                    align = TextAlign.Center,
                )
            }
        }
        Column(
            modifier = Modifier
                .bringIntoViewRequester(form)
                .padding(top = Space.medium, bottom = lerp(bottom, Space.medium, compact))
                .widthIn(max = Sizes.formPane),
            verticalArrangement = Arrangement.spacedBy(Space.small),
        ) {
            state.deviceUnlockOff?.let { DeviceUnlockOff(it, onDismissDeviceUnlockOff) }
            FormField(label = "Master password", error = state.error, showLabel = false) { label ->
                TextInput(
                    value = state.password,
                    onValue = onPassword,
                    label = label,
                    placeholder = label,
                    secret = true,
                    revealed = state.revealPassword,
                    error = state.error,
                    imeAction = ImeAction.Go,
                    onSubmit = unlock,
                    focus = passwordFocus,
                    trailing = {
                        RevealToggle(
                            revealed = state.revealPassword,
                            noun = "master password",
                            onToggle = onToggleReveal,
                            revealIcon = R.drawable.ic_action_reveal,
                            concealIcon = R.drawable.ic_action_conceal,
                        )
                    },
                )
            }
            PrimaryButton(
                value = if (state.busy) "Unlocking" else "Unlock",
                onClick = unlock,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
                busy = state.busy,
            )
            if (state.biometricOffered) {
                QuietButton(
                    value = deviceUnlockLabel(state.biometricStrong),
                    onClick = onBiometricUnlock,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !state.busy,
                    strong = true,
                )
            }
            if (state.recoveryOffered) {
                QuietButton(
                    value = "Use Recovery Key",
                    onClick = onUseRecoveryKey,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !state.busy,
                    strong = true,
                )
            }
        }
    }
}
