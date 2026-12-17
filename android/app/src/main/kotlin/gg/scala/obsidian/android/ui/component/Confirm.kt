package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun DiscardGuard(isNew: Boolean, onKeepEditing: () -> Unit, onDiscard: () -> Unit) =
    Dialog(onDismissRequest = onKeepEditing) {
        Column(
            modifier = Modifier
                .widthIn(max = Sizes.formPane)
                .clip(RoundedCornerShape(Radius.xlarge))
                .background(colors.bgOverlay)
                .border(1.dp, colors.borderDefault, RoundedCornerShape(Radius.xlarge))
                .padding(Space.roomy),
            verticalArrangement = Arrangement.spacedBy(Space.medium),
        ) {
            Heading(
                value = if (isNew) "Discard this item?" else "Discard changes?",
                style = text.title,
            )
            Label(
                value = "What you entered has not been saved.",
                style = text.body,
                color = colors.textSecondary,
            )
            DiscardActions(onKeepEditing, onDiscard)
        }
    }

@Composable
fun DiscardActions(onKeepEditing: () -> Unit, onDiscard: () -> Unit) = Layout(
    content = {
        SecondaryButton(value = "Keep editing", onClick = onKeepEditing)
        PrimaryButton(value = "Discard", onClick = onDiscard, danger = true)
    },
) { buttons, constraints ->
    val gap = Space.small.roundToPx()
    val width = constraints.maxWidth
    val half = (width - gap) / 2
    if (buttons.all { it.maxIntrinsicWidth(Constraints.Infinity) <= half }) {
        val keys = buttons.map { it.measure(Constraints.fixedWidth(half)) }
        layout(width, keys.maxOf { it.height }) {
            keys.forEachIndexed { index, key -> key.placeRelative(index * (width - half), 0) }
        }
    } else {
        val keys = buttons.map { it.measure(Constraints.fixedWidth(width)) }
        layout(width, keys.sumOf { it.height } + gap * (keys.size - 1)) {
            var y = 0
            keys.forEach {
                it.placeRelative(0, y)
                y += it.height + gap
            }
        }
    }
}
