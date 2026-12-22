package gg.scala.obsidian.android.ui.screen

import android.view.WindowManager
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.dismiss
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.Velocity
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import gg.scala.obsidian.android.BuildConfig
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import kotlin.math.roundToInt

@Composable
internal fun ItemActionsDialog(
    title: String,
    copies: List<Pair<String, () -> Boolean>>,
    edit: (() -> Boolean)?,
    busy: Boolean,
    onDismiss: () -> Unit,
) {
    val centered = wideWindow()
    val dismissDialog by rememberUpdatedState(onDismiss)
    var drag by remember(centered) { mutableFloatStateOf(0f) }
    val threshold = with(LocalDensity.current) { Sizes.touchTarget.toPx() }
    val finishDrag = {
        if (drag >= threshold) dismissDialog()
        drag = 0f
    }
    val finish by rememberUpdatedState(finishDrag)
    val scroll = remember(centered) {
        object : NestedScrollConnection {
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (source != NestedScrollSource.UserInput || drag <= 0f || available.y >= 0f) return Offset.Zero
                val consumed = available.y.coerceAtLeast(-drag)
                drag += consumed
                return Offset(0f, consumed)
            }

            override fun onPostScroll(consumed: Offset, available: Offset, source: NestedScrollSource): Offset {
                if (source != NestedScrollSource.UserInput || available.y <= 0f) return Offset.Zero
                drag += available.y
                return Offset(0f, available.y)
            }

            override suspend fun onPreFling(available: Velocity): Velocity {
                if (drag == 0f) return Velocity.Zero
                finish()
                return available
            }
        }
    }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
            securePolicy = if (BuildConfig.SECURE_SCREENS) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit,
        ),
    ) {
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        SideEffect {
            window?.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            window?.setDimAmount(0.5f)
        }

        val shape = if (centered) RoundedCornerShape(Radius.key)
        else RoundedCornerShape(topStart = Radius.key, topEnd = Radius.key)
        val close = remember { FocusRequester() }
        val rowCount = copies.size + if (edit == null) 0 else 1
        val rows = remember(rowCount) { List(rowCount) { FocusRequester() } }
        val first = rows.firstOrNull()?.takeUnless { busy } ?: close
        val last = rows.lastOrNull()?.takeUnless { busy } ?: close
        LaunchedEffect(first) { first.requestFocus() }

        Box(Modifier.fillMaxSize()) {
            Box(Modifier.matchParentSize().pointerInput(Unit) { detectTapGestures { dismissDialog() } })
            Box(
                modifier = Modifier.matchParentSize().windowInsetsPadding(WindowInsets.safeDrawing).imePadding(),
                contentAlignment = if (centered) Alignment.Center else Alignment.BottomCenter,
            ) {
                Column(
                    modifier = Modifier
                        .then(if (centered) Modifier.widthIn(max = Sizes.formPane) else Modifier)
                        .fillMaxWidth()
                        .offset { IntOffset(0, drag.roundToInt()) }
                        .clip(shape)
                        .background(colors.bgOverlay)
                        .pointerInput(Unit) { detectTapGestures {} }
                        .onPreviewKeyEvent {
                            if (it.key != Key.Escape) false
                            else {
                                if (it.type == KeyEventType.KeyUp) dismissDialog()
                                true
                            }
                        }
                        .semantics {
                            paneTitle = "Item actions"
                            dismiss {
                                onDismiss()
                                true
                            }
                        },
                ) {
                    if (!centered) {
                        Box(
                            modifier = Modifier.fillMaxWidth().size(Sizes.icon)
                                .draggable(
                                    state = rememberDraggableState { drag = (drag + it).coerceAtLeast(0f) },
                                    orientation = Orientation.Vertical,
                                    onDragStopped = { finishDrag() },
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            Box(
                                Modifier.size(Sizes.tile, Space.tiny)
                                    .clip(RoundedCornerShape(Radius.tiny)).background(colors.borderSubtle),
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().heightIn(min = Sizes.bar)
                            .padding(start = Space.medium, end = Space.tiny),
                        horizontalArrangement = Arrangement.spacedBy(Space.snug),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Heading(title, Modifier.weight(1f), style = text.title, maxLines = 2)
                        GlyphButton(R.drawable.ic_action_close, "Close", onDismiss, actionFocus(close, last, first))
                    }
                    Column(
                        Modifier.weight(1f, fill = false)
                            .then(if (centered) Modifier else Modifier.nestedScroll(scroll))
                            .verticalScroll(rememberScrollState())
                            .padding(bottom = Space.small),
                    ) {
                        copies.forEachIndexed { index, (label, activate) ->
                            ItemActionRow(
                                R.drawable.ic_action_copy,
                                label,
                                busy,
                                actionFocus(rows[index], rows.getOrNull(index - 1) ?: close, rows.getOrNull(index + 1) ?: close),
                            ) { activate() }
                        }
                        if (edit != null) {
                            if (copies.isNotEmpty()) Divider()
                            ItemActionRow(
                                R.drawable.ic_action_edit,
                                "Edit",
                                busy,
                                actionFocus(rows.last(), rows.getOrNull(rows.lastIndex - 1) ?: close, close),
                            ) { edit() }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ItemActionRow(
    icon: Int,
    label: String,
    busy: Boolean,
    modifier: Modifier,
    onClick: () -> Unit,
) = Row(
    modifier = modifier.fillMaxWidth().heightIn(min = Sizes.key)
        .clickable(enabled = !busy, role = Role.Button, onClick = onClick)
        .padding(horizontal = Space.medium, vertical = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = Alignment.CenterVertically,
) {
    val color = if (busy) colors.textDisabled else colors.textPrimary
    Glyph(icon, null, tint = color)
    Label(label, style = text.bodyLarge, color = color)
}

@Composable
private fun actionFocus(
    requester: FocusRequester,
    before: FocusRequester,
    after: FocusRequester,
): Modifier {
    var focused by remember { mutableStateOf(false) }
    return Modifier
        .focusRequester(requester)
        .focusProperties {
            previous = before
            up = before
            next = after
            down = after
        }
        .onFocusChanged { focused = it.isFocused }
        .then(if (focused) Modifier.border(2.dp, colors.borderFocus, RoundedCornerShape(Radius.medium)) else Modifier)
}
