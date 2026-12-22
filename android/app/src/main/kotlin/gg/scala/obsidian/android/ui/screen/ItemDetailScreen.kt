package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.password
import gg.scala.obsidian.android.REVEAL_MILLIS
import gg.scala.obsidian.android.changedAt
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.LoginTile
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.Tile
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemView
import kotlinx.coroutines.delay
import java.time.ZoneId

internal const val COPIED_MILLIS = 1_500L

private val labels = mapOf(
    "username" to "Username",
    "password" to "Password",
    "url" to "Website",
    "note" to "Note",
    "email" to "Email",
    "totp" to "One-time code",
)

@Composable
internal fun copyBarHeight(): Dp {
    val line = with(LocalDensity.current) { text.action.lineHeight.toDp() }
    return maxOf(Sizes.key, line + Space.small * 2) + Space.snug * 2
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
    if (view == null) return@Column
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
    val password = view.password
    val hasActions = actionsAvailable && (copyFields.isNotEmpty() || onEdit != null)
    var open by remember(item.vaultId, item.itemId, hasActions, onEdit != null) { mutableStateOf(false) }
    var restoreMore by remember(item.vaultId, item.itemId) { mutableStateOf(false) }
    var focusField by remember(item.vaultId, item.itemId) { mutableStateOf<String?>(null) }
    val moreFocus = remember { FocusRequester() }
    val headingFocus = remember { FocusRequester() }
    val copyFocus = remember(copyFields.map { it.name }) { copyFields.associate { it.name to FocusRequester() } }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val canActivate = {
        hasActions && !busy && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
    }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) {
        open = false
        restoreMore = false
        focusField = null
    }
    val focus = LocalFocusManager.current
    val keyboard = LocalSoftwareKeyboardController.current
    val more: @Composable () -> Unit = {
        if (hasActions) {
            GlyphButton(
                R.drawable.ic_action_more,
                "More actions",
                onClick = {
                    if (!open && canActivate()) {
                        focus.clearFocus()
                        keyboard?.hide()
                        open = true
                    }
                },
                modifier = Modifier.focusRequester(moreFocus),
                enabled = !busy,
            )
        }
    }
    val copyAction: (String, Boolean) -> Boolean = { name, fromDialog ->
        if (!canActivate() || open != fromDialog || focusField != null) {
            false
        } else {
            open = false
            focusField = name
            onCopy(name, labels[name] ?: name)
            true
        }
    }
    val editAction: (Boolean) -> Boolean = { fromDialog ->
        if (onEdit == null || !canActivate() || open != fromDialog) {
            false
        } else {
            open = false
            onEdit()
            true
        }
    }
    LaunchedEffect(restoreMore, focusField) {
        if (open) return@LaunchedEffect
        val selected = focusField
        if (selected != null) {
            (copyFocus[selected] ?: headingFocus).requestFocus()
            focusField = null
        } else if (restoreMore) {
            (if (hasActions && !busy) moreFocus else headingFocus).requestFocus()
            restoreMore = false
        }
    }
    LaunchedEffect(copied) {
        if (copied == null) return@LaunchedEffect
        delay(COPIED_MILLIS)
        onCopyShown()
    }
    if (onBack != null) {
        TopBar(back = if (findings == null) "Items" else "Security check", onBack = onBack, actions = more)
    }
    Column(
        modifier = Modifier
            .weight(1f)
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(
                horizontal = if (wide) Space.xlarge else Space.medium,
                vertical = Space.small,
            ),
    ) {
        Column(modifier = Modifier.widthIn(max = Sizes.detailPane)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = Space.small, bottom = Space.medium),
                horizontalArrangement = Arrangement.spacedBy(Space.medium),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (item.kind == "login") {
                    LoginTile(item.title, item.host, size = Sizes.tileLarge)
                } else {
                    Tile(item.title, size = Sizes.tileLarge, style = text.heading)
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(Space.tiny),
                ) {
                    Heading(
                        item.title,
                        modifier = Modifier.focusRequester(headingFocus).focusable().semantics {
                            if (!busy && hasActions && !open) {
                                customActions = copyFields.map { field ->
                                    CustomAccessibilityAction(copyLabel(field.name)) { copyAction(field.name, false) }
                                } + listOfNotNull(onEdit?.let {
                                    CustomAccessibilityAction("Edit") { editAction(false) }
                                })
                            }
                        },
                        style = text.heading,
                    )
                    val kind = if (view.summary.kind == "login") "Login" else "Item"
                    Label(kind, style = text.bodySmall, color = colors.textSecondary)
                }
                if (onEdit != null) {
                    GlyphButton(R.drawable.ic_action_edit, "Edit", { editAction(false) }, enabled = !busy)
                }
                if (onBack == null) more()
            }
            findings?.invoke()
            for (field in view.fields) {
                DetailField(
                    field = field,
                    revealed = revealedField == field.name,
                    revealedValue = revealedValue,
                    revealStartedAtNanos = revealStartedAtNanos.takeIf { revealedField == field.name },
                    expired = expiredReveal == field.name,
                    copied = copied == field.name,
                    wide = wide,
                    onReveal = onReveal,
                    onCopy = onCopy.takeIf { field !== password },
                    copyFocus = copyFocus[field.name],
                )
            }
            Label(
                value = "Changed ${changedAt(view.summary.updatedUnixSeconds, zone)}",
                modifier = Modifier.padding(top = Space.medium, bottom = Space.large),
                style = text.bodySmall,
                color = colors.textSecondary,
            )
        }
    }
    if (password != null) {
        val done = copied == password.name
        val caption = if (done) "Password copied" else "Copy password"
        Divider()
        PrimaryButton(
            value = caption,
            onClick = { onCopy(password.name, "Password") },
            modifier = Modifier
                .padding(horizontal = if (wide) Space.xlarge else Space.medium, vertical = Space.snug)
                .widthIn(max = Sizes.detailPane)
                .fillMaxWidth()
                .then(copyFocus[password.name]?.let { Modifier.focusRequester(it) } ?: Modifier)
                .semantics { if (done) liveRegion = LiveRegionMode.Polite },
            icon = if (done) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
            description = caption,
            done = done,
        )
    }
    if (open && hasActions) {
        ItemActionsDialog(
            title = item.title,
            copies = copyFields.map { field -> copyLabel(field.name) to { copyAction(field.name, true) } },
            edit = onEdit?.let { { editAction(true) } },
            busy = busy,
            onDismiss = {
                open = false
                restoreMore = true
            },
        )
    }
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
    onReveal: (String) -> Unit,
    onCopy: ((String, String) -> Unit)?,
    copyFocus: FocusRequester?,
) {
    val label = labels[field.name] ?: field.name
    FieldRow(
        label = label,
        height = if (wide) Sizes.fieldRowWide else Sizes.fieldRow,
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
                    modifier = if (revealStartedAtNanos != null) revealRing(revealStartedAtNanos) else Modifier,
                )
            }
            if (onCopy != null) {
                GlyphButton(
                    icon = if (copied) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
                    description = if (copied) "Copied" else copyLabel(field.name),
                    onClick = { onCopy(field.name, label) },
                    modifier = (if (copyFocus == null) Modifier else Modifier.focusRequester(copyFocus))
                        .semantics { if (copied) liveRegion = LiveRegionMode.Polite },
                    tint = if (copied) colors.statusSuccessFg else colors.textSecondary,
                )
            }
        },
    ) {
        when {
            !field.concealed -> Label(
                value = field.value.orEmpty(),
                style = text.bodyLarge,
                color = colors.textPrimary,
            )
            revealed -> Label(revealedValue.orEmpty(), style = text.secret)
            else -> Label(
                value = "••••••••••",
                modifier = Modifier.semantics {
                    contentDescription = if (expired) "$label hidden" else "Hidden"
                    if (expired) liveRegion = LiveRegionMode.Polite
                },
                style = text.secret,
                color = colors.textSecondary,
            )
        }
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
