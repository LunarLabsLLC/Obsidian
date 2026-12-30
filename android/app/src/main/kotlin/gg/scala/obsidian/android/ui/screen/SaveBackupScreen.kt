package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.backup.BackupFailure
import gg.scala.obsidian.android.backup.BackupState
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import kotlinx.coroutines.delay

private const val SLOW_MILLIS = 8_000L

internal const val BACKUP_SUMMARY = "Save a copy of your own vaults, including Trash."

@Composable
fun SaveBackupScreen(
    state: BackupState,
    onBack: () -> Unit,
    onSave: () -> Unit,
    onShowKit: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(back = "Settings", onBack = onBack)
    key(state.step == BackupStep.SAVED) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = Space.large, vertical = Space.large),
            verticalArrangement = Arrangement.spacedBy(Space.roomy),
        ) {
            if (state.step == BackupStep.SAVED) {
                Saved(state.fileName, onDone = onBack)
            } else {
                Offer(state, onBack, onSave, onShowKit)
            }
        }
    }
}

@Composable
private fun Offer(
    state: BackupState,
    onCancel: () -> Unit,
    onSave: () -> Unit,
    onShowKit: () -> Unit,
) {
    val progress = when (state.step) {
        BackupStep.MAKING -> "Making backup…"
        BackupStep.SEALED, BackupStep.CHOOSING -> "Choosing where to save…"
        BackupStep.WRITING -> "Saving backup…"
        else -> null
    }
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Save an encrypted backup")
        Label(BACKUP_SUMMARY, style = text.body, color = colors.textSecondary)
    }
    Point(
        icon = R.drawable.ic_status_warning,
        value = "Anyone with this file and its Recovery Key can read it. Keep them in different places.",
        tint = colors.statusWarningFg,
    )
    Excluded()
    Point(
        icon = R.drawable.ic_field_password,
        value = "Your current Recovery Key opens this file. If your key changes, keep the old one for this backup.",
    )
    Point(
        icon = R.drawable.ic_action_delete,
        value = "This copy won’t update itself. Items you permanently delete later stay in this file.",
    )
    when (state.step) {
        BackupStep.NO_KEY -> {
            Banner(
                icon = R.drawable.ic_status_info,
                value = "This vault has no Recovery Key. It can’t make an encrypted backup.",
            )
            return
        }
        BackupStep.KEY_PENDING, BackupStep.KEY_UNCHECKED -> Banner(
            icon = R.drawable.ic_status_info,
            value = "Save and check your Recovery Key first.",
        )
        else -> Label(
            value = "Obsidian may lock while you choose where to save. Unlock to continue.",
            style = text.support,
            color = colors.textSecondary,
        )
    }
    if (state.failure != null) {
        Banner(
            icon = R.drawable.ic_status_danger,
            value = state.failure.message,
            error = true,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
        )
    }
    if (state.step == BackupStep.MAKING || state.step == BackupStep.WRITING) StillWorking(state.step)
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = progress
                ?: if (state.failure == BackupFailure.NOT_WRITTEN) "Choose another location" else "Save backup",
            onClick = onSave,
            modifier = Modifier.fillMaxWidth(),
            enabled = state.step == BackupStep.READY &&
                state.failure != BackupFailure.KEY_UNCONFIRMED_ELSEWHERE,
            busy = progress != null,
        )
        if (state.step == BackupStep.KEY_PENDING) {
            QuietButton("Show the kit", onShowKit, Modifier.fillMaxWidth())
        }
        if (state.step != BackupStep.WRITING) QuietButton("Cancel", onCancel, Modifier.fillMaxWidth())
    }
}

@Composable
private fun Saved(fileName: String?, onDone: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Backup saved", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        if (fileName != null) Label(fileName, style = text.secret)
    }
    Label("Keep a copy somewhere you can reach if you lose this device.", style = text.body)
    Excluded()
    PrimaryButton(value = "Done", onClick = onDone, modifier = Modifier.fillMaxWidth())
}

@Composable
internal fun StillWorking(step: Enum<*>) {
    var slow by remember(step) { mutableStateOf(false) }
    LaunchedEffect(step) {
        delay(SLOW_MILLIS)
        slow = true
    }
    if (slow) {
        Label(
            value = "Still working. Keep Obsidian open.",
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            style = text.support,
            color = colors.textSecondary,
        )
    }
}

@Composable
internal fun Excluded() = Point(
    icon = R.drawable.ic_status_info,
    value = "Not in it: shared vaults and files attached to items.",
    detail = "Shares, organizations and emergency access won’t come back.",
)

@Composable
private fun Point(
    @DrawableRes icon: Int,
    value: String,
    detail: String? = null,
    tint: Color = colors.textSecondary,
) = Row(horizontalArrangement = Arrangement.spacedBy(Space.snug)) {
    Glyph(icon, null, tint = tint)
    Column(
        modifier = Modifier.weight(1f),
        verticalArrangement = Arrangement.spacedBy(Space.tiny),
    ) {
        Label(value, style = if (detail == null) text.body else text.titleSmall)
        if (detail != null) Label(detail, style = text.body, color = colors.textSecondary)
    }
}
