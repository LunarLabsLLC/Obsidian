package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.FillableData
import androidx.compose.ui.autofill.createFromText
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.editableText
import androidx.compose.ui.semantics.error as invalidField
import androidx.compose.ui.semantics.fillableData
import androidx.compose.ui.semantics.inputText
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.textSelectionRange
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val ENTER = setOf(Key.Enter, Key.NumPadEnter)
private val FOCUS_WIDTH = 3.dp
private val FOCUS_GAP = 2.dp

fun Modifier.focusRing(shown: Boolean, color: Color, corner: Dp): Modifier = drawBehind {
    if (shown) {
        val width = FOCUS_WIDTH.toPx()
        val out = FOCUS_GAP.toPx() + width / 2
        drawRoundRect(
            color = color,
            topLeft = Offset(-out, -out),
            size = Size(size.width + out * 2, size.height + out * 2),
            cornerRadius = CornerRadius(corner.toPx() + out),
            style = Stroke(width),
        )
    }
}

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
    minLines: Int = 1,
    readOnly: Boolean = false,
    transformation: VisualTransformation = VisualTransformation.None,
    focus: FocusRequester = remember { FocusRequester() },
    keyboard: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Next,
    onSubmit: (() -> Unit)? = null,
    filled: Boolean = false,
    leading: @Composable (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    val style: TextStyle = if (secret) text.secret.copy(fontSize = 16.sp, lineHeight = 24.sp) else text.bodyLarge
    val message = error
    var focused by remember { mutableStateOf(false) }
    val ring = colors.borderFocus
    val corner = if (filled) Radius.key else Radius.field
    val shape = RoundedCornerShape(corner)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = if (filled) Sizes.search else Sizes.field)
            .focusRing(focused, ring, corner)
            .clip(shape)
            .background(if (filled) colors.bgInset else colors.bgSurface)
            .border(
                width = 1.dp,
                color = when {
                    message != null -> colors.statusDangerFg
                    filled -> Color.Transparent
                    else -> colors.borderStrong
                },
                shape = shape,
            )
            .padding(start = if (filled) Space.snug else Space.medium, end = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(if (filled) Space.snug else Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        leading?.invoke()
        Box(
            modifier = Modifier
                .weight(1f)
                .padding(vertical = if (minLines > 1) Space.snug else 0.dp),
            contentAlignment = if (minLines > 1) Alignment.TopStart else Alignment.CenterStart,
        ) {
            if (value.isEmpty() && placeholder != null) {
                Label(placeholder, style = text.bodyLarge, color = colors.textTertiary, maxLines = minLines)
            }
            EditableText(
                value = value,
                onValue = onValue,
                style = style,
                focus = focus,
                modifier = Modifier
                    .onFocusChanged { focused = it.isFocused }
                    .onPreviewKeyEvent { event ->
                        val submits = minLines > 1 && event.key in ENTER && onSubmit != null
                        if (submits && event.type == KeyEventType.KeyDown) onSubmit?.invoke()
                        submits
                    },
                label = label,
                secret = secret,
                revealed = revealed,
                error = message,
                singleLine = singleLine,
                minLines = minLines,
                readOnly = readOnly,
                transformation = transformation,
                keyboard = keyboard,
                imeAction = imeAction,
                onSubmit = onSubmit,
            )
        }
        trailing?.invoke()
    }
}

@Composable
private fun EditableText(
    value: String,
    onValue: (String) -> Unit,
    style: TextStyle,
    focus: FocusRequester,
    modifier: Modifier = Modifier,
    label: String? = null,
    secret: Boolean = false,
    revealed: Boolean = false,
    error: String? = null,
    singleLine: Boolean = true,
    minLines: Int = 1,
    readOnly: Boolean = false,
    transformation: VisualTransformation = VisualTransformation.None,
    keyboard: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Next,
    onSubmit: (() -> Unit)? = null,
    cursor: Color = colors.textPrimary,
    saved: Boolean = false,
    decoration: @Composable (@Composable () -> Unit) -> Unit = { it() },
) {
    val masked = saved && !revealed
    var edited by remember(masked) {
        mutableStateOf(TextFieldValue(value, TextRange(if (secret) value.length else 0)))
    }
    var sent by remember(value) { mutableStateOf(value) }
    BasicTextField(
        value = if (masked) TextFieldValue(value, TextRange(value.length)) else edited.copy(text = value),
        onValueChange = { next ->
            edited = next
            if (next.text != sent) {
                sent = next.text
                onValue(next.text)
            }
        },
        modifier = modifier
            .fillMaxWidth()
            .focusRequester(focus)
            .semantics {
                if (label != null) contentDescription = if (masked) "$label, saved" else label
                if (error != null) invalidField(error)
                if (saved) {
                    inputText = AnnotatedString("")
                    FillableData.createFromText("")?.let { fillableData = it }
                }
                if (masked) {
                    editableText = AnnotatedString("")
                    textSelectionRange = TextRange.Zero
                }
            },
        textStyle = style.copy(color = colors.textPrimary),
        cursorBrush = SolidColor(cursor),
        singleLine = singleLine,
        minLines = minLines,
        readOnly = readOnly,
        visualTransformation = when {
            secret && !revealed -> PasswordVisualTransformation()
            else -> transformation
        },
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboard,
            imeAction = imeAction,
            autoCorrectEnabled = if (secret) false else null,
        ),
        keyboardActions = KeyboardActions(
            onDone = { onSubmit?.invoke() },
            onGo = { onSubmit?.invoke() },
        ),
        decorationBox = decoration,
    )
}

@Composable
fun LineInput(
    value: String,
    onValue: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    secret: Boolean = false,
    revealed: Boolean = false,
    saved: Boolean = false,
    hint: String? = null,
    singleLine: Boolean = true,
    readOnly: Boolean = false,
    focus: FocusRequester = remember { FocusRequester() },
    keyboard: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Next,
    actions: @Composable () -> Unit = {},
) = Column(modifier.fillMaxWidth()) {
    val style = when {
        secret && revealed -> text.secret.copy(fontSize = 16.sp, lineHeight = 24.sp)
        secret -> text.hiddenValue
        singleLine -> text.fieldValue
        else -> text.bodyLarge
    }
    var focused by remember { mutableStateOf(false) }
    Row(
        modifier = Modifier.underline(focused, resting = singleLine),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        EditableText(
            value = value,
            onValue = onValue,
            style = style,
            focus = focus,
            modifier = Modifier.weight(1f).onFocusChanged { focused = it.isFocused },
            label = label,
            secret = secret,
            revealed = revealed,
            singleLine = singleLine,
            readOnly = readOnly,
            keyboard = keyboard,
            imeAction = imeAction,
            cursor = colors.textLink,
            saved = saved,
        ) { field ->
            Column(
                modifier = Modifier.heightIn(min = Sizes.fieldRowLarge).padding(vertical = Space.snug),
                verticalArrangement = Arrangement.spacedBy(Space.hair, Alignment.CenterVertically),
            ) {
                Label(label, Modifier.clearAndSetSemantics {}, text.fieldLabel, colors.textSecondary)
                Box(Modifier.padding(top = if (singleLine) Space.none else Space.passage)) {
                    if (value.isEmpty() && placeholder != null) {
                        Label(placeholder, style = style, color = colors.textTertiary)
                    }
                    field()
                }
            }
        }
        actions()
    }
    FieldNotes(null, hint, Modifier.padding(vertical = Space.small))
}

@Composable
fun TitleInput(
    value: String,
    onValue: (String) -> Unit,
    caption: String,
    focus: FocusRequester,
    modifier: Modifier = Modifier,
    error: String? = null,
    readOnly: Boolean = false,
) {
    var focused by remember { mutableStateOf(false) }
    EditableText(
        value = value,
        onValue = onValue,
        style = text.itemTitle,
        focus = focus,
        modifier = modifier.onFocusChanged { focused = it.isFocused },
        label = "Title",
        error = error,
        readOnly = readOnly,
        cursor = colors.textLink,
    ) { field ->
        Column(
            modifier = Modifier.heightIn(min = Sizes.touchTarget),
            verticalArrangement = Arrangement.spacedBy(Space.hair, Alignment.CenterVertically),
        ) {
            Box(Modifier.fillMaxWidth().underline(focused, invalid = error != null).padding(bottom = Space.hair)) {
                if (value.isEmpty()) Label("Title", style = text.itemTitle, color = colors.textTertiary)
                field()
            }
            Label(caption, Modifier.clearAndSetSemantics {}, text.fieldLabel, colors.textSecondary)
        }
    }
}

@Composable
private fun Modifier.underline(focused: Boolean, resting: Boolean = false, invalid: Boolean = false): Modifier {
    val color = when {
        invalid -> colors.statusDangerFg
        focused -> colors.textLink
        resting -> colors.borderDefault
        else -> Color.Transparent
    }
    val thickness = if (focused) 2.dp else 1.dp
    return drawBehind {
        val height = thickness.toPx()
        drawRect(color, Offset(0f, size.height - height), Size(size.width, height))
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
    tint: Color = colors.textPrimary,
) = GlyphButton(
    icon = if (revealed) concealIcon else revealIcon,
    description = if (revealed) "Hide $noun" else "Show $noun",
    onClick = onToggle,
    modifier = modifier,
    tint = tint,
)
