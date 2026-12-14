package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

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
    tint: Color = colors.textSecondary,
    enabled: Boolean = true,
) = Box(
    modifier = modifier
        .size(Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, onClickLabel = description, role = Role.Button) { onClick() },
    contentAlignment = Alignment.Center,
) {
    Glyph(icon, description, tint = if (enabled) tint else colors.textDisabled)
}

@Composable
fun PrimaryButton(
    value: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    danger: Boolean = false,
) = Box(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .background(
            when {
                !enabled -> colors.bgSelected
                danger -> colors.statusDangerSolid
                else -> colors.accentDefault
            },
        )
        .clickable(enabled = enabled, role = Role.Button) { onClick() }
        .padding(horizontal = Space.medium, vertical = Space.snug),
    contentAlignment = Alignment.Center,
) {
    Label(
        value = value,
        style = text.bodyLarge.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.Medium),
        color = when {
            !enabled -> colors.textDisabled
            danger -> colors.statusDangerOnSolid
            else -> colors.textOnAccent
        },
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
        .clip(RoundedCornerShape(Radius.medium))
        .border(1.dp, colors.borderDefault, RoundedCornerShape(Radius.medium))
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
    emphasized: Boolean = false,
) = Box(
    modifier = modifier
        .sizeIn(minWidth = if (emphasized) Sizes.touchTarget else Space.none, minHeight = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, role = Role.Button) { onClick() }
        .padding(horizontal = Space.snug, vertical = Space.snug),
    contentAlignment = Alignment.Center,
) {
    Label(
        value = value,
        style = if (emphasized) text.title else text.body,
        color = when {
            !enabled -> colors.textDisabled
            emphasized -> colors.textPrimary
            else -> colors.textSecondary
        },
        maxLines = 2,
        align = TextAlign.Center,
    )
}

@Composable
fun Tile(
    initial: String,
    modifier: Modifier = Modifier,
    size: Dp = Sizes.tile,
    style: TextStyle = text.title,
) = Box(
    modifier = modifier
        .size(size)
        .clip(RoundedCornerShape(Radius.large))
        .background(colors.statusNeutralBg)
        .border(1.dp, colors.statusNeutralBorder, RoundedCornerShape(Radius.large)),
    contentAlignment = Alignment.Center,
) {
    Label(initial.take(1).uppercase(), style = style, color = colors.statusNeutralFg)
}

@Composable
fun Banner(
    @DrawableRes icon: Int,
    value: String,
    foreground: Color,
    background: Color,
    border: Color,
    modifier: Modifier = Modifier,
    onDismiss: (() -> Unit)? = null,
) = Row(
    modifier = modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(Radius.medium))
        .background(background)
        .border(1.dp, border, RoundedCornerShape(Radius.medium))
        .padding(horizontal = Space.snug, vertical = Space.small),
    horizontalArrangement = Arrangement.spacedBy(Space.small),
) {
    Glyph(icon, null, modifier = Modifier.padding(top = Space.hair), tint = foreground)
    Label(value, Modifier.weight(1f), style = text.bodySmall)
    if (onDismiss != null) GlyphButton(R.drawable.ic_action_close, "Dismiss", onDismiss)
}

@Composable
fun GroupHead(value: String, modifier: Modifier = Modifier) = Heading(
    value = value,
    modifier = modifier
        .fillMaxWidth()
        .background(colors.bgSurface)
        .padding(start = Space.medium, end = Space.medium, top = Space.snug, bottom = Space.tiny),
    style = text.caption,
    color = colors.textTertiary,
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
            .padding(horizontal = Space.medium, vertical = Space.large),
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
    count: (@Composable () -> Unit)? = null,
    labelAction: (@Composable () -> Unit)? = null,
    field: @Composable (String) -> Unit,
) = Column(
    modifier = modifier.fillMaxWidth(),
    verticalArrangement = Arrangement.spacedBy(Space.tiny),
) {
    val shown = remember { BringIntoViewRequester() }
    LaunchedEffect(error) { if (error != null) shown.bringIntoView() }
    if (labelAction == null) {
        Label(label, style = text.label, color = colors.textSecondary)
    } else {
        Row(
            horizontalArrangement = Arrangement.spacedBy(Space.small),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Label(label, modifier = Modifier.weight(1f), style = text.label, color = colors.textSecondary)
            labelAction()
        }
    }
    field(label)
    Row(horizontalArrangement = Arrangement.spacedBy(Space.small)) {
        Box(modifier = Modifier.weight(1f)) {
            if (error != null) {
                Label(
                    value = error,
                    modifier = Modifier.bringIntoViewRequester(shown).semantics {
                        liveRegion = if (urgent) LiveRegionMode.Assertive else LiveRegionMode.Polite
                    },
                    style = text.bodySmall,
                    color = colors.statusDangerFg,
                )
            } else if (hint != null) {
                Label(hint, style = text.bodySmall, color = colors.textSecondary)
            }
        }
        count?.invoke()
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
fun VerticalRule(modifier: Modifier = Modifier) = Box(
    modifier = modifier
        .width(1.dp)
        .background(colors.borderDefault),
)
