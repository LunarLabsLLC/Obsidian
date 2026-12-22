package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.password
import gg.scala.obsidian.android.REVEAL_MILLIS
import gg.scala.obsidian.android.changedAt
import gg.scala.obsidian.android.codeMillisLeft
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.component.BackButton
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.ItemTile
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.kindName
import gg.scala.obsidian.android.ui.component.throughNavigationBar
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.delay
import java.time.ZoneId

internal const val COPIED_MILLIS = 1_500L

private const val HIDDEN_VALUE = "••••••••••••"
private const val HIDDEN_CODE = "••• •••"
private val WEB_ADDRESS = Regex("(https?://)([^/?#]+)(.*)", RegexOption.IGNORE_CASE)
private val order = listOf("username", "password", "totp", "url", "note")
private val BAR_INSET = 28.dp

private val labels = mapOf(
    "username" to "Username",
    "password" to "Password",
    "url" to "Website",
    "note" to "Notes",
    "email" to "Email",
    "totp" to "One-time code",
)

@Composable
internal fun copyBarHeight(): Dp {
    val line = with(LocalDensity.current) { text.action.lineHeight.toDp() }
    return maxOf(Sizes.key, line + Space.small * 2) + Space.medium + barInset()
}

@Composable
internal fun barInset(): Dp {
    val system = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    return (BAR_INSET - system).coerceAtLeast(Space.tiny)
}

@Composable
fun ItemDetailScreen(
    view: ItemView?,
    revealedField: String?,
    revealedValue: String?,
    revealStartedAtNanos: Long?,
    expiredReveal: String?,
    copied: String?,
    zone: ZoneId,
    wide: Boolean,
    vault: VaultView?,
    onBack: (() -> Unit)?,
    onEdit: (() -> Unit)?,
    onReveal: (String) -> Unit,
    onCopy: (String, String) -> Unit,
    onCopyShown: () -> Unit,
    modifier: Modifier = Modifier,
    busy: Boolean = false,
    actionsAvailable: Boolean = true,
    findings: (@Composable () -> Unit)? = null,
) = Column(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
    if (view == null) {
        if (wide) Box(
            Modifier.fillMaxSize().throughNavigationBar(colors.bgInset),
            contentAlignment = Alignment.Center,
        ) {
            Padlock(Sizes.tileLarge - Space.small, Modifier.alpha(0.7f))
        }
        return@Column
    }
    val item = view.summary
    val copyFields = remember(view.fields) {
        val counts = view.fields.groupingBy { copyLabel(it.name) }.eachCount()
        view.fields.filter { field ->
            counts[copyLabel(field.name)] == 1 && field.name.isNotBlank() && field.name != "totp" &&
                when (field.kind) {
                    "hidden" -> field.name == "password"
                    "text", "url", "multiline", "email", "phone", "date", "number" -> !field.value.isNullOrEmpty()
                    else -> false
                }
        }.sortedBy { field ->
            when (field.name) {
                "username" -> 0
                "password" -> 1
                "url" -> 2
                "note" -> 3
                else -> 4
            }
        }
    }
    val fields = remember(view.fields) {
        view.fields.sortedBy { field -> order.indexOf(field.name).takeIf { it >= 0 } ?: order.size }
    }
    val password = view.password
    val headingFocus = remember { FocusRequester() }
    val copyFocus = remember(copyFields.map { it.name }) { copyFields.associate { it.name to FocusRequester() } }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val canActivate = { actionsAvailable && !busy && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) }
    var focusField by remember(item.vaultId, item.itemId) { mutableStateOf<String?>(null) }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { focusField = null }
    LaunchedEffect(focusField) {
        val selected = focusField ?: return@LaunchedEffect
        (copyFocus[selected] ?: headingFocus).requestFocus()
        focusField = null
    }
    val copyAction: (String) -> Boolean = { name ->
        if (!canActivate() || focusField != null) {
            false
        } else {
            focusField = name
            onCopy(name, labels[name] ?: name)
            true
        }
    }
    val editAction: () -> Boolean = {
        if (onEdit == null || !canActivate()) {
            false
        } else {
            onEdit()
            true
        }
    }
    LaunchedEffect(copied) {
        if (copied == null) return@LaunchedEffect
        delay(COPIED_MILLIS)
        onCopyShown()
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.bar)
            .padding(horizontal = if (wide) Space.xlarge else Space.medium),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null && findings != null) {
            BackButton("Security check", onBack)
        } else if (onBack != null) {
            GlyphButton(R.drawable.ic_action_back, "Back", onBack, size = Sizes.iconLarge)
        }
        if (wide) {
            Label(vault?.name.orEmpty(), Modifier.weight(1f), text.fieldLabel, colors.textSecondary, maxLines = 1)
        } else {
            Spacer(Modifier.weight(1f))
        }
        if (onEdit != null && wide) {
            EditButton({ editAction() }, enabled = !busy)
        } else if (onEdit != null) {
            GlyphButton(R.drawable.ic_action_edit, "Edit", { editAction() }, enabled = !busy)
        }
    }
    Column(
        modifier = Modifier
            .weight(1f)
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.large)
            .padding(top = if (wide) Space.xlarge + Space.small else Space.roomy, bottom = Space.roomy),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(modifier = Modifier.widthIn(max = Sizes.detailPane)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = Space.roomy),
                horizontalArrangement = Arrangement.spacedBy(Space.medium),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                ItemTile(item.title, item.kind, item.host, size = Sizes.tileLarge)
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
                    Heading(
                        item.title,
                        modifier = Modifier.focusRequester(headingFocus).focusable().semantics {
                            if (!busy && actionsAvailable && (copyFields.isNotEmpty() || onEdit != null)) {
                                customActions = copyFields.map { field ->
                                    CustomAccessibilityAction(copyLabel(field.name)) { copyAction(field.name) }
                                } + listOfNotNull(onEdit?.let {
                                    CustomAccessibilityAction("Edit") { editAction() }
                                })
                            }
                        },
                        style = text.itemTitle,
                        maxLines = 3,
                    )
                    Crumb(vault.takeIf { wide }, kindName(item.kind))
                }
            }
            findings?.invoke()
            fields.forEachIndexed { index, field ->
                DetailField(
                    field = field,
                    revealed = revealedField == field.name,
                    revealedValue = revealedValue,
                    revealStartedAtNanos = revealStartedAtNanos.takeIf { revealedField == field.name },
                    expired = expiredReveal == field.name,
                    copied = copied == field.name,
                    wide = wide,
                    divided = index < fields.lastIndex,
                    onReveal = onReveal,
                    onCopy = onCopy.takeIf { field !== password },
                    copyFocus = copyFocus[field.name],
                )
            }
            Label(
                value = "Changed ${changedAt(view.summary.updatedUnixSeconds, zone)}",
                modifier = Modifier.padding(top = Space.large),
                style = text.support,
                color = colors.textSecondary,
            )
        }
    }
    if (password != null) {
        val done = copied == password.name
        val caption = if (done) "Password copied" else "Copy password"
        ActionBar(Modifier.align(Alignment.CenterHorizontally)) {
            PrimaryButton(
                value = caption,
                onClick = { onCopy(password.name, "Password") },
                modifier = Modifier
                    .fillMaxWidth()
                    .then(copyFocus[password.name]?.let { Modifier.focusRequester(it) } ?: Modifier)
                    .semantics { if (done) liveRegion = LiveRegionMode.Polite },
                icon = if (done) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
                description = caption,
                done = done,
            )
        }
    }
}

@Composable
internal fun ActionBar(modifier: Modifier = Modifier, action: @Composable () -> Unit) = Column(
    modifier.widthIn(max = Sizes.detailPane + Space.huge),
) {
    Divider()
    Box(
        Modifier.padding(start = Space.roomy, end = Space.roomy, top = Space.medium, bottom = barInset()),
    ) { action() }
}

@Composable
private fun EditButton(onClick: () -> Unit, enabled: Boolean) = Box(
    modifier = Modifier
        .sizeIn(minWidth = Sizes.tile, minHeight = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .semantics { contentDescription = "Edit" }
        .padding(horizontal = Space.tiny),
    contentAlignment = Alignment.Center,
) {
    Label(
        value = "Edit",
        modifier = Modifier.clearAndSetSemantics {},
        style = text.rowTitle,
        color = if (enabled) colors.textLink else colors.textDisabled,
    )
}

@Composable
private fun Crumb(vault: VaultView?, kind: String) = Row(
    horizontalArrangement = Arrangement.spacedBy(Space.tiny),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (vault != null) {
        val icon = if (vault.personal) R.drawable.ic_vault_home else R.drawable.ic_nav_vault
        Glyph(icon, null, size = Sizes.iconSmall, tint = colors.textSecondary)
        Label(vault.name, style = text.fieldLabel, color = colors.textSecondary)
        Glyph(R.drawable.ic_chevron_right, null, size = Sizes.iconSmall, tint = colors.textSecondary)
    }
    Label(kind, style = text.fieldLabel, color = colors.textSecondary)
}

private fun copyLabel(name: String): String = "Copy ${(labels[name] ?: name).lowercase()}"

@Composable
private fun DetailField(
    field: ItemFieldView,
    revealed: Boolean,
    revealedValue: String?,
    revealStartedAtNanos: Long?,
    expired: Boolean,
    copied: Boolean,
    wide: Boolean,
    divided: Boolean,
    onReveal: (String) -> Unit,
    onCopy: ((String, String) -> Unit)?,
    copyFocus: FocusRequester?,
) {
    val label = labels[field.name] ?: field.name
    val button = if (wide) Modifier.size(Sizes.tile) else Modifier
    val passage = field.kind == "multiline" && !field.concealed
    val address = field.value?.takeIf { field.kind == "url" }?.let(WEB_ADDRESS::matchEntire)
    FieldRow(
        label = label,
        modifier = if (passage && onCopy != null) {
            (copyFocus?.let { Modifier.focusRequester(it) } ?: Modifier)
                .clickable(onClickLabel = copyLabel(field.name), role = Role.Button) { onCopy(field.name, label) }
        } else {
            Modifier
        },
        height = Sizes.fieldRowLarge,
        divided = divided,
        actions = {
            if (field.concealed) {
                GlyphButton(
                    icon = if (revealed) {
                        R.drawable.ic_action_conceal
                    } else {
                        R.drawable.ic_action_reveal
                    },
                    description = if (revealed) {
                        "Hide ${label.lowercase()}"
                    } else {
                        "Show ${label.lowercase()}"
                    },
                    onClick = { onReveal(field.name) },
                    modifier = if (revealStartedAtNanos != null) button.then(revealRing(revealStartedAtNanos)) else button,
                )
            }
            if (wide && address != null) {
                val links = LocalUriHandler.current
                GlyphButton(
                    icon = R.drawable.ic_action_open,
                    description = "Open website",
                    onClick = { runCatching { links.openUri(address.value) } },
                    modifier = button,
                )
            }
            if (onCopy != null && !passage) {
                GlyphButton(
                    icon = if (copied) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
                    description = if (copied) "Copied" else copyLabel(field.name),
                    onClick = { onCopy(field.name, label) },
                    modifier = (if (copyFocus == null) button else button.focusRequester(copyFocus))
                        .semantics { if (copied) liveRegion = LiveRegionMode.Polite },
                    tint = if (copied) colors.statusSuccessFg else colors.textPrimary,
                )
            }
        },
    ) {
        val period = field.codePeriod
        when {
            address != null -> {
                val (scheme, host, rest) = address.destructured
                val quiet = SpanStyle(color = colors.textSecondary)
                BasicText(
                    text = buildAnnotatedString {
                        if (scheme.equals("http://", ignoreCase = true)) withStyle(quiet) { append(scheme) }
                        append(host)
                        withStyle(quiet) { append(rest.removeSuffix("/")) }
                    },
                    style = text.fieldValue.copy(color = colors.textPrimary),
                )
            }
            !field.concealed -> Label(
                value = field.value.orEmpty(),
                modifier = if (passage) Modifier.padding(top = Space.hair) else Modifier,
                style = if (passage) text.bodyLarge else text.fieldValue,
            )
            period != null -> Row(
                horizontalArrangement = Arrangement.spacedBy(Space.snug),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (revealed) {
                    Label(grouped(revealedValue.orEmpty()), style = text.hiddenValue)
                } else {
                    HiddenValue(HIDDEN_CODE, label, expired, FontWeight.SemiBold)
                }
                CodeTimer(period)
            }
            revealed -> Label(revealedValue.orEmpty(), style = text.secret.copy(fontSize = 16.sp, lineHeight = 24.sp))
            else -> HiddenValue(HIDDEN_VALUE, label, expired)
        }
    }
}

internal fun grouped(code: String): String =
    if (code.length < 6) code else code.chunked((code.length + 1) / 2).joinToString(" ")

@Composable
private fun HiddenValue(dots: String, label: String, expired: Boolean, weight: FontWeight = FontWeight.Medium) = Label(
    value = dots,
    modifier = Modifier.semantics {
        contentDescription = if (expired) "$label hidden" else "Hidden"
        if (expired) liveRegion = LiveRegionMode.Polite
    },
    style = text.hiddenValue.copy(fontWeight = weight),
)

@Composable
private fun CodeTimer(period: UInt) {
    val left by produceState(codeMillisLeft(period, System.currentTimeMillis()), period) {
        while (true) {
            value = codeMillisLeft(period, System.currentTimeMillis())
            delay((value - 1) % 1_000 + 1)
        }
    }
    val seconds = (left + 999) / 1_000
    val track = colors.borderDefault
    val ink = colors.textPrimary
    Box(
        modifier = Modifier
            .size(Space.xlarge)
            .clearAndSetSemantics { contentDescription = "New code in $seconds seconds" }
            .drawBehind {
                val stroke = 2.67.dp.toPx()
                val inset = 1.78.dp.toPx()
                drawCircle(track, radius = size.width / 2 - inset, style = Stroke(stroke))
                drawArc(
                    color = ink,
                    startAngle = -90f,
                    sweepAngle = 360f * seconds / period.toLong(),
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = Size(size.width - 2 * inset, size.height - 2 * inset),
                    style = Stroke(stroke, cap = StrokeCap.Round),
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        Label("$seconds", style = text.timer)
    }
}

@Composable
private fun revealRing(startedAtNanos: Long): Modifier {
    var frameNanos by remember(startedAtNanos) { mutableLongStateOf(System.nanoTime()) }
    LaunchedEffect(startedAtNanos) {
        while (true) {
            val frame = System.nanoTime()
            val elapsed = ((frame - startedAtNanos) / 1_000_000).coerceAtLeast(0)
            frameNanos = frame
            if (elapsed >= REVEAL_MILLIS) break
            delay(1_000 - elapsed % 1_000)
        }
    }
    val foreground = colors.textPrimary
    val track = colors.borderSubtle
    return Modifier
        .semantics { stateDescription = "Automatically hides after ${REVEAL_MILLIS / 1_000} seconds" }
        .drawBehind {
            val elapsed = ((frameNanos - startedAtNanos) / 1_000_000_000 * 1_000).coerceIn(0, REVEAL_MILLIS)
            val stroke = Stroke(2.dp.toPx())
            val diameter = 32.dp.toPx() - stroke.width
            val origin = Offset(center.x - diameter / 2, center.y - diameter / 2)
            drawCircle(track, radius = diameter / 2, style = stroke)
            drawArc(
                color = foreground,
                startAngle = -90f,
                sweepAngle = 360f * (REVEAL_MILLIS - elapsed) / REVEAL_MILLIS,
                useCenter = false,
                topLeft = origin,
                size = Size(diameter, diameter),
                style = stroke,
            )
        }
}
