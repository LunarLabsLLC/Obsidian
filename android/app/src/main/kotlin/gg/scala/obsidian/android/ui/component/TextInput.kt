package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.error as invalidField
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun TextInput(
    value: String,
    onValue: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    secret: Boolean = false,
    revealed: Boolean = false,
    error: String? = null,
    singleLine: Boolean = true,
    keyboard: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Next,
    onSubmit: (() -> Unit)? = null,
    leading: @Composable (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    val style: TextStyle = if (secret) text.secret else text.bodyLarge
    val message = error
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.touchTarget)
            .clip(RoundedCornerShape(Radius.medium))
            .background(colors.bgInset)
            .border(
                width = 1.dp,
                color = if (message != null) colors.statusDangerFg else colors.borderStrong,
                shape = RoundedCornerShape(Radius.medium),
            )
            .padding(start = Space.snug, end = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        leading?.invoke()
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
            if (value.isEmpty() && placeholder != null) {
                Label(placeholder, style = style, color = colors.textTertiary, maxLines = 1)
            }
            BasicTextField(
                value = value,
                onValueChange = onValue,
                modifier = Modifier
                    .fillMaxWidth()
                    .semantics {
                        if (label != null) contentDescription = label
                        if (message != null) invalidField(message)
                    },
                textStyle = style.copy(color = colors.textPrimary),
                cursorBrush = SolidColor(colors.textPrimary),
                singleLine = singleLine,
                visualTransformation = when {
                    secret && !revealed -> PasswordVisualTransformation()
                    else -> VisualTransformation.None
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (secret) KeyboardType.Password else keyboard,
                    imeAction = imeAction,
                    autoCorrectEnabled = if (secret) false else null,
                ),
                keyboardActions = androidx.compose.foundation.text.KeyboardActions(
                    onDone = { onSubmit?.invoke() },
                    onGo = { onSubmit?.invoke() },
                ),
            )
        }
        trailing?.invoke()
    }
}

@Composable
fun RevealToggle(
    revealed: Boolean,
    noun: String,
    onToggle: () -> Unit,
    @DrawableRes revealIcon: Int,
    @DrawableRes concealIcon: Int,
    modifier: Modifier = Modifier,
) = GlyphButton(
    icon = if (revealed) concealIcon else revealIcon,
    description = if (revealed) "Hide $noun" else "Show $noun",
    onClick = onToggle,
    modifier = modifier,
)
