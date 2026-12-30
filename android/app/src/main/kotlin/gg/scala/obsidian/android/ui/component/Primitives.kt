package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.offset
import androidx.compose.runtime.getValue
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.graphicsLayer
import gg.scala.obsidian.android.ui.brand.Seam
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private const val PRESSED_SCALE = 0.975f
private const val PRESS_MILLIS = 120
private const val SPIN_MILLIS = 1000
private val NOTE_GLYPH = 14.sp
private val BANNER_GLYPH = 20.sp

@Composable
fun Label(
    value: String,
    modifier: Modifier = Modifier,
    style: TextStyle = text.body,
    color: Color = colors.textPrimary,
    maxLines: Int = Int.MAX_VALUE,
    align: TextAlign = TextAlign.Start,
) = BasicText(
    text = value,
    modifier = modifier,
    style = style.copy(color = color, textAlign = align),
    maxLines = maxLines,
    overflow = TextOverflow.Ellipsis,
)

@Composable
fun Heading(
    value: String,
    modifier: Modifier = Modifier,
    style: TextStyle = text.display,
    color: Color = colors.textPrimary,
    maxLines: Int = Int.MAX_VALUE,
) = Label(
    value = value,
    modifier = modifier.semantics { heading() },
    style = style,
    color = color,
    maxLines = maxLines,
)

@Composable
fun Glyph(
    @DrawableRes icon: Int,
    description: String?,
    modifier: Modifier = Modifier,
    size: Dp = Sizes.icon,
    tint: Color = colors.textPrimary,
) = androidx.compose.foundation.Image(
    painter = painterResource(icon),
    contentDescription = description,
    modifier = modifier.size(size),
    contentScale = ContentScale.Fit,
    colorFilter = ColorFilter.tint(tint),
)

@Composable
fun GlyphButton(
    @DrawableRes icon: Int,
    description: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color = colors.textPrimary,
    enabled: Boolean = true,
    size: Dp = Sizes.icon,
) = Box(
    modifier = modifier
        .size(Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, onClickLabel = description, role = Role.Button) { onClick() },
    contentAlignment = Alignment.Center,
) {
    Glyph(icon, description, size = size, tint = if (enabled) tint else colors.textDisabled)
}

@Composable
fun PrimaryButton(
    value: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    danger: Boolean = false,
    busy: Boolean = false,
    @DrawableRes icon: Int = R.drawable.ic_key_enter,
    description: String? = null,
    done: Boolean = false,
    muted: Boolean = false,
) {
    if (danger) {
        DangerButton(value, onClick, modifier, enabled)
        return
    }
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val hovered by interaction.collectIsHoveredAsState()
    val focused by interaction.collectIsFocusedAsState()
    val scale by animateFloatAsState(if (pressed) PRESSED_SCALE else 1f, tween(PRESS_MILLIS), label = "key")
    val shape = RoundedCornerShape(Radius.key)
    val live = (enabled || busy) && !muted
    Row(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .heightIn(min = Sizes.key)
            .height(IntrinsicSize.Min)
            .focusRing(focused, colors.borderFocus, Radius.key)
            .clip(shape)
            .background(
                when {
                    !live -> colors.borderDefault
                    done -> colors.statusSuccessFg
                    pressed -> colors.accentPressed
                    hovered -> colors.accentHover
                    else -> colors.accentDefault
                },
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && !busy,
                role = Role.Button,
            ) { onClick() }
            .semantics { if (description != null) contentDescription = description },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val ink = when {
            !live -> colors.textSecondary
            done -> colors.bgSurface
            else -> colors.textOnAccent
        }
        Label(
            value = value,
            modifier = Modifier
                .weight(1f)
                .padding(start = Space.roomy, end = Space.small, top = Space.small, bottom = Space.small)
                .then(if (description == null) Modifier else Modifier.clearAndSetSemantics {}),
            style = text.action,
            color = ink,
        )
        Box(
            modifier = Modifier
                .width(Sizes.keyCap)
                .fillMaxHeight(),
            contentAlignment = Alignment.Center,
        ) {
            if (live) {
                Seam(colors.bgSurface, Modifier.matchParentSize().offset(x = -Space.hair))
                Seam(if (done) colors.statusSuccessFg else colors.accentCap, Modifier.matchParentSize())
            }
            if (busy) Spinner(ink) else Glyph(icon, null, tint = ink)
        }
    }
}

@Composable
private fun Spinner(tint: Color) {
    val turn by rememberInfiniteTransition(label = "busy").animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(SPIN_MILLIS, easing = LinearEasing)),
        label = "turn",
    )
    Glyph(R.drawable.ic_state_busy, null, modifier = Modifier.rotate(turn), tint = tint)
}

@Composable
private fun DangerButton(value: String, onClick: () -> Unit, modifier: Modifier, enabled: Boolean) = Box(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.key))
        .background(if (enabled) colors.statusDangerSolid else colors.borderDefault)
        .clickable(enabled = enabled, role = Role.Button) { onClick() }
        .padding(horizontal = Space.medium, vertical = Space.snug),
    contentAlignment = Alignment.Center,
) {
    Label(
        value = value,
        style = text.bodyLarge.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.Medium),
        color = if (enabled) colors.statusDangerOnSolid else colors.textSecondary,
        maxLines = 1,
    )
}

@Composable
fun SecondaryButton(
    value: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    @DrawableRes icon: Int? = null,
    enabled: Boolean = true,
) = Row(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.key))
        .border(1.dp, colors.borderStrong, RoundedCornerShape(Radius.key))
        .clickable(enabled = enabled, role = Role.Button) { onClick() }
        .padding(horizontal = Space.medium, vertical = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.small, Alignment.CenterHorizontally),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (icon != null) Glyph(icon, null, tint = colors.textPrimary)
    Label(
        value = value,
        style = text.bodyLarge.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.Medium),
        color = if (enabled) colors.textPrimary else colors.textDisabled,
        maxLines = 2,
        align = TextAlign.Center,
    )
}

@Composable
fun QuietButton(
    value: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    strong: Boolean = false,
) = Box(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, role = Role.Button) { onClick() }
        .padding(horizontal = Space.snug, vertical = Space.snug),
    contentAlignment = Alignment.Center,
) {
    Label(
        value = value,
        style = if (strong) text.title else text.quietAction,
        color = if (enabled) colors.textLink else colors.textDisabled,
        maxLines = 2,
        align = TextAlign.Center,
    )
}

@Composable
fun Banner(
    @DrawableRes icon: Int,
    value: String,
    modifier: Modifier = Modifier,
    error: Boolean = false,
    onDismiss: (() -> Unit)? = null,
    title: String? = null,
    message: String? = null,
    warning: Boolean = false,
    announce: Boolean = false,
) = Row(
    modifier = modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(Radius.xlarge))
        .background(colors.bgInset)
        .padding(horizontal = Space.medium, vertical = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = if (title == null && message == null) Alignment.CenterVertically else Alignment.Top,
) {
    Glyph(
        icon,
        null,
        modifier = Modifier.padding(top = Space.hair),
        size = with(LocalDensity.current) { BANNER_GLYPH.toDp() },
        tint = when {
            error -> colors.statusDangerFg
            warning -> colors.statusWarningFg
            else -> colors.textSecondary
        },
    )
    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.small)) {
        Column(
            modifier = if (announce) Modifier.semantics(mergeDescendants = true) {
                liveRegion = LiveRegionMode.Polite
            } else Modifier,
            verticalArrangement = Arrangement.spacedBy(Space.tiny),
        ) {
            if (title != null) Label(title, style = text.label)
            Label(value, style = text.fieldLabel)
        }
        if (!message.isNullOrBlank()) {
            Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
                Label("Server message", style = text.label)
                BasicText(
                    text = message,
                    style = text.support.copy(color = colors.textPrimary, textDirection = TextDirection.Content),
                )
            }
        }
    }
    if (onDismiss != null) GlyphButton(R.drawable.ic_action_close, "Dismiss", onDismiss)
}

@Composable
fun GroupHead(value: String, modifier: Modifier = Modifier, top: Dp = Space.roomy) = Heading(
    value = value,
    modifier = modifier
        .fillMaxWidth()
        .background(colors.bgSurface)
        .padding(start = Space.roomy, end = Space.roomy, top = top, bottom = Space.small),
    style = text.group,
    color = colors.textSecondary,
)

@Composable
fun SectionHead(value: String, modifier: Modifier = Modifier) = Label(
    value = value,
    modifier = modifier.padding(top = Space.large, bottom = Space.tiny),
    style = text.label,
    color = colors.textTertiary,
)

@Composable
fun EmptyState(title: String, body: String? = null, action: (@Composable () -> Unit)? = null) =
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = Space.roomy, vertical = Space.large),
        verticalArrangement = Arrangement.spacedBy(Space.snug),
    ) {
        Label(title, style = text.titleSmall, color = colors.textPrimary)
        if (body != null) Label(body, style = text.body, color = colors.textSecondary)
        action?.invoke()
    }

@Composable
fun FormField(
    label: String,
    modifier: Modifier = Modifier,
    hint: String? = null,
    error: String? = null,
    urgent: Boolean = false,
    announceHint: Boolean = false,
    count: (@Composable () -> Unit)? = null,
    labelAction: (@Composable () -> Unit)? = null,
    showLabel: Boolean = true,
    field: @Composable (String) -> Unit,
) = Column(
    modifier = modifier.fillMaxWidth(),
    verticalArrangement = Arrangement.spacedBy(Space.small),
) {
    if (showLabel) FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(Space.small, Alignment.Start),
        verticalArrangement = Arrangement.spacedBy(Space.tiny),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        Label(label, style = text.fieldLabel, color = colors.textPrimary)
        if (labelAction != null) {
            Spacer(Modifier.weight(1f))
            labelAction()
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(Space.passage)) {
        field(label)
        FieldNotes(error, hint, urgent = urgent, announceHint = announceHint, count = count)
    }
}

@Composable
internal fun FieldNotes(
    error: String?,
    hint: String?,
    modifier: Modifier = Modifier,
    urgent: Boolean = false,
    announceHint: Boolean = false,
    count: (@Composable () -> Unit)? = null,
) {
    val shown = remember { BringIntoViewRequester() }
    LaunchedEffect(error) { if (error != null) shown.bringIntoView() }
    if (error != null) {
        val density = LocalDensity.current
        val glyph = with(density) { NOTE_GLYPH.toDp() }
        val line = with(density) { text.fieldLabel.lineHeight.toDp() }
        Row(
            modifier = modifier.bringIntoViewRequester(shown).semantics {
                liveRegion = if (urgent) LiveRegionMode.Assertive else LiveRegionMode.Polite
            },
            horizontalArrangement = Arrangement.spacedBy(Space.passage),
        ) {
            Glyph(
                R.drawable.ic_status_danger,
                null,
                modifier = Modifier.padding(top = (line - glyph) / 2),
                size = glyph,
                tint = colors.statusDangerFg,
            )
            Label(error, style = text.fieldLabel, color = colors.statusDangerFg)
        }
    }
    if (hint != null || count != null) {
        Row(modifier, horizontalArrangement = Arrangement.spacedBy(Space.small)) {
            Box(modifier = Modifier.weight(1f)) {
                if (hint != null) {
                    Label(
                        value = hint,
                        modifier = Modifier.semantics { if (announceHint) liveRegion = LiveRegionMode.Polite },
                        style = text.support,
                        color = colors.textSecondary,
                    )
                }
            }
            count?.invoke()
        }
    }
}

@Composable
fun Progress(step: Int, modifier: Modifier = Modifier, count: Int = 3) = Row(
    modifier = modifier.semantics { contentDescription = "Step $step of $count" },
    horizontalArrangement = Arrangement.spacedBy(Space.small),
) {
    for (dot in 1..count) {
        Box(
            modifier = Modifier
                .size(width = if (dot == step) Space.large else Space.small, height = Space.small)
                .clip(CircleShape)
                .background(
                    when {
                        dot == step -> colors.accentDefault
                        dot < step -> colors.borderStrong
                        else -> colors.borderDefault
                    },
                ),
        )
    }
}

@Composable
fun Divider(modifier: Modifier = Modifier) = Box(
    modifier = modifier
        .fillMaxWidth()
        .height(1.dp)
        .background(colors.borderDefault),
)

@Composable
fun Modifier.throughNavigationBar(color: Color): Modifier {
    val bar = WindowInsets.navigationBars.getBottom(LocalDensity.current)
    return drawBehind { drawRect(color, size = Size(size.width, size.height + bar)) }
}

@Composable
fun VerticalRule(modifier: Modifier = Modifier) = Box(
    modifier = modifier
        .width(1.dp)
        .throughNavigationBar(colors.borderDefault),
)
