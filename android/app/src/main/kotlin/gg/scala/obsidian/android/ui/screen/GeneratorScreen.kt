package gg.scala.obsidian.android.ui.screen

import android.content.res.ColorStateList
import android.graphics.drawable.GradientDrawable
import android.widget.SeekBar
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import gg.scala.obsidian.android.GeneratorOptions
import gg.scala.obsidian.android.GeneratorState
import gg.scala.obsidian.android.MAX_PASSWORD_LENGTH
import gg.scala.obsidian.android.MIN_PASSWORD_LENGTH
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.SwitchRow
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val TRACK = 4.dp
private val THUMB = 20.dp

@Composable
fun GeneratorScreen(
    state: GeneratorState,
    back: String,
    wide: Boolean,
    onBack: () -> Unit,
    onChange: ((GeneratorOptions) -> GeneratorOptions) -> Unit,
    onReveal: () -> Unit,
    onUse: () -> Unit,
) = EditorPage(
    title = "Generator",
    back = back,
    onBack = onBack,
    wide = wide,
    action = {
        PrimaryButton(
            "Use password",
            onClick = onUse,
            enabled = state.ready,
            modifier = Modifier.fillMaxWidth(),
            icon = R.drawable.ic_action_confirm,
        )
    },
) {
    Heading("Generator", style = text.pageTitle)
    Spacer(Modifier.height(Space.large))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.bar)
            .border(1.dp, colors.borderStrong, RoundedCornerShape(Radius.key))
            .padding(start = Space.medium, end = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(if (wide) Space.none else Space.tiny),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        GeneratedPassword(state, Modifier.weight(1f).padding(vertical = Space.snug))
        if (!state.failed) {
            RevealToggle(
                revealed = state.revealed != null,
                noun = "password",
                onToggle = onReveal,
                revealIcon = R.drawable.ic_action_reveal,
                concealIcon = R.drawable.ic_action_conceal,
                tint = colors.textSecondary,
            )
        }
        GlyphButton(
            R.drawable.ic_action_regenerate,
            if (state.failed) "Retry generation" else "Regenerate",
            { onChange { it } },
            tint = colors.textSecondary,
        )
    }
    Spacer(Modifier.height(Space.large))
    LengthRow(state.options.length) { length -> onChange { it.copy(length = length) } }
    Option("Uppercase letters", state.options.uppercase) { checked -> onChange { it.copy(uppercase = checked) } }
    Option("Digits", state.options.digits) { checked -> onChange { it.copy(digits = checked) } }
    Option("Symbols", state.options.symbols) { checked -> onChange { it.copy(symbols = checked) } }
}

@Composable
private fun GeneratedPassword(state: GeneratorState, modifier: Modifier) {
    val secret = text.secret.copy(fontSize = 16.sp, lineHeight = 24.sp)
    when {
        state.failed -> Label(
            value = "Couldn’t generate a password",
            modifier = modifier.semantics { liveRegion = LiveRegionMode.Polite },
            style = text.bodyLarge,
        )
        state.revealed != null -> Label(state.revealed, modifier, secret)
        else -> Label(
            value = "•".repeat(state.options.length),
            modifier = modifier.clearAndSetSemantics {
                contentDescription = if (state.ready) "Password generated, hidden" else "Generating password"
                liveRegion = LiveRegionMode.Polite
            },
            style = secret.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.094.em),
        )
    }
}

@Composable
private fun Option(label: String, checked: Boolean, onChange: (Boolean) -> Unit) = Box {
    SwitchRow(
        label = label,
        checked = checked,
        onChange = onChange,
        modifier = Modifier.heightIn(min = Sizes.fieldRow),
        style = text.fieldValue,
    )
    Divider()
}

@Composable
private fun LengthRow(length: Int, onChange: (Int) -> Unit) {
    val label = @Composable { Label("Length", style = text.fieldValue) }
    val count = @Composable {
        Label(length.toString(), style = text.fieldValue.copy(fontWeight = FontWeight.SemiBold))
    }
    if (LocalDensity.current.fontScale >= 1.3f) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            label()
            count()
        }
        LengthSlider(length, Modifier.fillMaxWidth(), onChange)
    } else {
        Row(
            modifier = Modifier.heightIn(min = Sizes.fieldRow),
            horizontalArrangement = Arrangement.spacedBy(Space.roomy),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            label()
            LengthSlider(length, Modifier.weight(1f), onChange)
            count()
        }
    }
}

@Composable
private fun LengthSlider(length: Int, modifier: Modifier, onChange: (Int) -> Unit) {
    val change by rememberUpdatedState(onChange)
    val accent = ColorStateList.valueOf(colors.accentDefault.toArgb())
    val track = ColorStateList.valueOf(colors.borderStrong.toArgb())
    val (line, knob) = with(LocalDensity.current) { TRACK.roundToPx() to THUMB.roundToPx() }
    AndroidView(
        modifier = modifier.height(Sizes.touchTarget),
        factory = { context ->
            SeekBar(context).apply {
                max = MAX_PASSWORD_LENGTH
                min = MIN_PASSWORD_LENGTH
                keyProgressIncrement = 1
                contentDescription = "Password length"
                setPadding(0, 0, 0, 0)
                maxHeight = line
                progressDrawable = GradientDrawable().apply { cornerRadius = line / 2f }
                thumb = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setSize(knob, knob)
                }
                thumbOffset = 0
                splitTrack = false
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
            (slider.progressDrawable as GradientDrawable).color = track
            (slider.thumb as GradientDrawable).color = accent
        },
    )
}
