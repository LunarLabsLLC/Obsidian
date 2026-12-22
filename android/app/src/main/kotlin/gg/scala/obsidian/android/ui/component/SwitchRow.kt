package gg.scala.obsidian.android.ui.component

import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private const val SLIDE_MILLIS = 120

@Composable
fun SwitchRow(
    label: String,
    helper: String? = null,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    note: String? = null,
    style: TextStyle = text.bodyLarge,
) = Row(
    modifier = modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.touchTarget)
        .toggleable(
            value = checked,
            enabled = enabled,
            role = Role.Switch,
            onValueChange = onChange,
        )
        .padding(vertical = Space.small),
    horizontalArrangement = Arrangement.spacedBy(Space.medium),
    verticalAlignment = if (helper == null && note == null) Alignment.CenterVertically else Alignment.Top,
) {
    Column(
        modifier = Modifier.weight(1f),
        verticalArrangement = Arrangement.spacedBy(Space.tiny),
    ) {
        Label(
            value = label,
            style = style,
            color = if (enabled || checked) colors.textPrimary else colors.textDisabled,
        )
        if (helper != null) Label(helper, style = text.bodySmall, color = colors.textSecondary)
        if (note != null) Label(note, style = text.bodySmall, color = colors.textSecondary)
    }
    Track(checked = checked, enabled = enabled)
}

@Composable
private fun Track(checked: Boolean, enabled: Boolean) {
    val inset = (Sizes.switchHeight - Sizes.switchKnob) / 2
    val knob by animateDpAsState(
        targetValue = if (checked) Sizes.switchWidth - Sizes.switchHeight else 0.dp,
        animationSpec = tween(SLIDE_MILLIS),
        label = "switch",
    )
    Box(
        modifier = Modifier
            .size(width = Sizes.switchWidth, height = Sizes.switchHeight)
            .clip(CircleShape)
            .background(
                when {
                    !enabled -> colors.borderDefault
                    checked -> colors.accentDefault
                    else -> colors.borderStrong
                },
            ),
        contentAlignment = Alignment.CenterStart,
    ) {
        Box(
            modifier = Modifier
                .offset(x = knob + inset)
                .size(Sizes.switchKnob)
                .clip(CircleShape)
                .background(Color.White),
        )
    }
}
