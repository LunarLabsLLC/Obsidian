package gg.scala.obsidian.android.ui.screen

import android.content.res.ColorStateList
import android.widget.SeekBar
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import gg.scala.obsidian.android.GeneratorOptions
import gg.scala.obsidian.android.GeneratorState
import gg.scala.obsidian.android.MAX_PASSWORD_LENGTH
import gg.scala.obsidian.android.MIN_PASSWORD_LENGTH
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.SwitchRow
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun GeneratorScreen(
    state: GeneratorState,
    itemsBackLabel: String,
    onBack: (() -> Unit)?,
    onChange: ((GeneratorOptions) -> GeneratorOptions) -> Unit,
    onReveal: () -> Unit,
    onCopy: () -> Unit,
    onUse: () -> Unit,
) {
    val title = if (state.editor) "Generate password" else "Generator"
    Column(Modifier.fillMaxSize().background(colors.bgSurface).semantics { paneTitle = title }) {
        TopBar(
            title = title,
            back = if (state.editor) "Cancel" else itemsBackLabel,
            onBack = onBack,
            titleBelowActions = onBack != null,
        )
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(Space.medium),
            verticalArrangement = Arrangement.spacedBy(Space.medium),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth()
                    .background(colors.bgInset, RoundedCornerShape(Radius.medium))
                    .padding(Space.small),
            ) {
                val status = when {
                    state.failed -> "Couldn’t generate a password"
                    state.ready -> "Password generated"
                    else -> "Generating password"
                }
                Label(
                    value = status,
                    style = text.bodySmall,
                    modifier = Modifier.padding(Space.small).semantics { liveRegion = LiveRegionMode.Polite },
                )
                if (state.ready) {
                    Label(
                        value = state.revealed ?: "•".repeat(state.options.length),
                        modifier = Modifier.padding(horizontal = Space.small).then(
                            if (state.revealed == null) Modifier.clearAndSetSemantics {
                                contentDescription = "Password hidden"
                            } else Modifier,
                        ),
                        style = text.secret,
                    )
                }
                Row(Modifier.align(Alignment.End)) {
                    if (state.ready) {
                        RevealToggle(
                            revealed = state.revealed != null,
                            noun = "password",
                            onToggle = onReveal,
                            revealIcon = R.drawable.ic_action_reveal,
                            concealIcon = R.drawable.ic_action_conceal,
                        )
                    }
                    GlyphButton(
                        R.drawable.ic_action_regenerate,
                        if (state.failed) "Retry generation" else "Regenerate",
                        { onChange { it } },
                    )
                }
            }
            Column {
                LengthSlider(state.options.length) { length -> onChange { it.copy(length = length) } }
                SwitchRow("Uppercase", checked = state.options.uppercase, onChange = { checked ->
                    onChange { it.copy(uppercase = checked) }
                })
                SwitchRow("Numbers", checked = state.options.digits, onChange = { checked ->
                    onChange { it.copy(digits = checked) }
                })
                SwitchRow("Symbols", checked = state.options.symbols, onChange = { checked ->
                    onChange { it.copy(symbols = checked) }
                })
            }
            val copyFeedback = Modifier.fillMaxWidth().semantics {
                if (state.copied) liveRegion = LiveRegionMode.Polite
            }
            val copyLabel = if (state.copied) "Copied" else "Copy password"
            if (state.editor) {
                PrimaryButton(
                    "Use password",
                    onClick = onUse,
                    enabled = state.ready,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                )
                SecondaryButton(copyLabel, onClick = onCopy, modifier = copyFeedback, enabled = state.ready)
            } else {
                PrimaryButton(
                    copyLabel,
                    onClick = onCopy,
                    modifier = copyFeedback.heightIn(min = 52.dp),
                    enabled = state.ready,
                )
            }
        }
    }
}

@Composable
private fun LengthSlider(length: Int, onChange: (Int) -> Unit) {
    val change by rememberUpdatedState(onChange)
    val accent = ColorStateList.valueOf(colors.accentDefault.toArgb())
    val track = ColorStateList.valueOf(colors.borderStrong.toArgb())
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Label("Length", style = text.bodyLarge)
        Label(length.toString(), style = text.bodyLarge)
    }
    AndroidView(
        modifier = Modifier.fillMaxWidth().heightIn(min = Sizes.touchTarget),
        factory = { context ->
            SeekBar(context).apply {
                max = MAX_PASSWORD_LENGTH
                min = MIN_PASSWORD_LENGTH
                keyProgressIncrement = 1
                contentDescription = "Password length"
                setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                    override fun onProgressChanged(bar: SeekBar, value: Int, fromUser: Boolean) {
                        if (fromUser) change(value)
                    }

                    override fun onStartTrackingTouch(bar: SeekBar) = Unit
                    override fun onStopTrackingTouch(bar: SeekBar) = Unit
                })
            }
        },
        update = { slider ->
            slider.progress = length
            slider.thumbTintList = accent
            slider.progressTintList = accent
            slider.progressBackgroundTintList = track
        },
    )
}
