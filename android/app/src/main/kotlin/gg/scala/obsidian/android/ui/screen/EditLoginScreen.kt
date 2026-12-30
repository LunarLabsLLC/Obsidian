package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.component.FieldNotes
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.ItemTile
import gg.scala.obsidian.android.ui.component.LineInput
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TitleInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.component.pageScroll
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import kotlinx.coroutines.launch
import kotlin.math.floor

private val PINNED_FROM = 320.dp
private val BAR_PADLOCK = 36.4.dp
private val BAR_PADLOCK_EDGE = 3.2.dp
private val CURSOR_CLEARANCE = 28.dp

internal fun loginTitle(isNew: Boolean): String = if (isNew) "New login" else "Edit login"

private fun host(website: String): String = website
    .substringAfter("://")
    .split('/', '?', '#')
    .first()
    .substringAfterLast('@')
    .substringBefore(':')

@Composable
internal fun EditorPage(
    title: String,
    back: String,
    onBack: () -> Unit,
    wide: Boolean,
    form: Boolean = false,
    action: @Composable () -> Unit,
    content: @Composable () -> Unit,
) = BoxWithConstraints(
    Modifier.fillMaxSize().background(colors.bgSurface).semantics { paneTitle = title },
) {
    val density = LocalDensity.current
    val clearance = with(density) { CURSOR_CLEARANCE.toPx() }
    val edge = with(density) { Space.roomy.roundToPx().toFloat() }
    val spec = remember(clearance, edge) {
        object : BringIntoViewSpec {
            override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float): Float {
                if (size > containerSize && size < containerSize + clearance) return offset + size - containerSize
                val space = floor((containerSize - size) / 2).coerceIn(0f, edge)
                return super.calculateScrollDistance(offset - space, size + 2 * space, containerSize)
            }
        }
    }
    val card = wide && form
    val spread = wide && !form
    val pinned = !card && maxHeight >= PINNED_FROM * LocalDensity.current.fontScale
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        TopBar(
            modifier = if (spread) Modifier.padding(horizontal = Space.medium) else Modifier,
            back = back,
            onBack = onBack,
        ) {
            Padlock(
                BAR_PADLOCK,
                Modifier
                    .padding(end = if (card) Space.medium else if (spread) Space.none else Space.small)
                    .offset(x = BAR_PADLOCK_EDGE),
                deep = true,
            )
        }
        val fieldSpec = LocalBringIntoViewSpec.current
        CompositionLocalProvider(LocalBringIntoViewSpec provides spec) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .pageScroll()
                    .padding(horizontal = Space.large)
                    .padding(top = if (spread) Space.xlarge + Space.small else Space.roomy, bottom = Space.roomy),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                CompositionLocalProvider(LocalBringIntoViewSpec provides fieldSpec) {
                    Column(Modifier.widthIn(max = if (card) Sizes.formPane else Sizes.detailPane)) {
                        content()
                        if (!pinned) {
                            Spacer(Modifier.height(Space.large))
                            action()
                        }
                    }
                }
            }
        }
        if (pinned) ActionBar { action() }
    }
}

@Composable
fun EditLoginScreen(
    draft: LoginDraft,
    titleError: String?,
    busy: Boolean,
    onChange: ((LoginDraft) -> LoginDraft) -> Unit,
    onCancel: () -> Unit,
    onSave: () -> Unit,
    wide: Boolean = false,
    onGenerate: () -> Unit = {},
    restorePasswordFocus: Boolean = false,
    onPasswordFocusRestored: () -> Unit = {},
    shownPassword: String? = null,
    revealStartedAtNanos: Long? = null,
    onRevealSaved: () -> Unit = {},
) {
    val revealed = shownPassword != null || (draft.revealPassword && !draft.keepPassword)
    val passwordFocus = remember { FocusRequester() }
    val titleFocus = remember { FocusRequester() }
    val titleRow = remember { BringIntoViewRequester() }
    val scope = rememberCoroutineScope()
    val inputMode = LocalInputModeManager.current
    val save = {
        onSave()
        if (draft.title.isBlank()) {
            titleFocus.requestFocus()
            scope.launch { titleRow.bringIntoView() }
        }
    }
    LaunchedEffect(restorePasswordFocus) {
        if (restorePasswordFocus) {
            passwordFocus.requestFocus()
            onPasswordFocusRestored()
        }
    }
    LaunchedEffect(draft.itemId) {
        if (draft.itemId != null && !restorePasswordFocus && inputMode.inputMode == InputMode.Keyboard) {
            titleFocus.requestFocus()
        }
    }
    val title = loginTitle(draft.isNew)
    EditorPage(
        title = title,
        back = "Cancel",
        onBack = onCancel,
        wide = wide,
        action = {
            PrimaryButton(
                value = when {
                    busy -> "Saving"
                    draft.isNew -> "Save login"
                    else -> "Save changes"
                },
                onClick = save,
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
                busy = busy,
                icon = R.drawable.ic_action_confirm,
            )
        },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().bringIntoViewRequester(titleRow),
            horizontalArrangement = Arrangement.spacedBy(Space.medium),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ItemTile(draft.title, "login", host(draft.website), size = Sizes.tileLarge)
            TitleInput(
                value = draft.title,
                onValue = { value -> onChange { it.copy(title = value) } },
                caption = title,
                focus = titleFocus,
                modifier = Modifier.weight(1f),
                error = titleError,
                readOnly = busy,
            )
        }
        FieldNotes(titleError, null, Modifier.padding(top = Space.small))
        Spacer(Modifier.height(Space.roomy))
        LineInput(
            value = draft.username,
            onValue = { value -> onChange { it.copy(username = value) } },
            label = "Username",
            readOnly = busy,
            placeholder = "you@example.com",
            keyboard = KeyboardType.Email,
        )
        LineInput(
            value = shownPassword ?: draft.passwordField,
            onValue = { value -> onChange { it.withPassword(value, shownPassword) } },
            label = "Password",
            focus = passwordFocus,
            readOnly = busy,
            secret = true,
            revealed = revealed,
            saved = draft.keepPassword,
            hint = "Saving removes the saved password.".takeIf { draft.removesPassword },
        ) {
            GlyphButton(
                R.drawable.ic_action_generate,
                "Generate password",
                onGenerate,
                enabled = !busy,
            )
            RevealToggle(
                revealed = revealed,
                noun = "password",
                onToggle = {
                    if (draft.keepPassword) {
                        onRevealSaved()
                    } else {
                        onChange { it.copy(revealPassword = !it.revealPassword) }
                    }
                },
                revealIcon = R.drawable.ic_action_reveal,
                concealIcon = R.drawable.ic_action_conceal,
                modifier = revealStartedAtNanos?.let { revealRing(it) } ?: Modifier,
            )
        }
        LineInput(
            value = draft.website,
            onValue = { value -> onChange { it.copy(website = value) } },
            label = "Website",
            readOnly = busy,
            placeholder = "https://example.com",
            keyboard = KeyboardType.Uri,
        )
        LineInput(
            value = draft.note,
            onValue = { value -> onChange { it.copy(note = value) } },
            label = "Notes",
            readOnly = busy,
            singleLine = false,
            imeAction = ImeAction.Default,
        )
    }
}
