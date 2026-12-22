package gg.scala.obsidian.android.ui.screen

import android.text.format.Formatter
import androidx.compose.foundation.focusable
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
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.PickedBackup
import gg.scala.obsidian.android.backup.RestoreCounts
import gg.scala.obsidian.android.backup.RestoreReview
import gg.scala.obsidian.android.backup.RestoreState
import gg.scala.obsidian.android.backup.RestoreStep
import gg.scala.obsidian.android.backup.counted
import gg.scala.obsidian.android.backup.grouped
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RecoveryKeyField
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

internal const val RESTORE_SUMMARY =
    "Review what this backup would add. Your existing items stay as they are."

@Composable
fun RestoreBackupScreen(
    state: VaultUiState,
    restore: RestoreState,
    zone: ZoneId,
    onBack: () -> Unit,
    onChoose: () -> Unit,
    onRecoveryKey: (String) -> Unit,
    onOpen: () -> Unit,
    onAdd: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(
        back = if (restore.added == null) "Settings" else "All items",
        onBack = onBack.takeIf { restore.step != RestoreStep.ADDING },
    )
    key(restore.review != null, restore.added != null, restore.recounts) {
        val heading = remember { FocusRequester() }
        LaunchedEffect(Unit) { if (restore.step != RestoreStep.KEY) heading.requestFocus() }
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = Space.large, vertical = Space.large),
            verticalArrangement = Arrangement.spacedBy(Space.roomy),
        ) {
            val added = restore.added
            val review = restore.review
            when {
                added != null -> Added(added, heading, onDone = onBack)
                review != null -> Review(restore, review, zone, heading, onCancel = onBack, onAdd = onAdd)
                else -> Source(state, restore, heading, onBack, onChoose, onRecoveryKey, onOpen)
            }
        }
    }
}

@Composable
private fun Source(
    state: VaultUiState,
    restore: RestoreState,
    heading: FocusRequester,
    onCancel: () -> Unit,
    onChoose: () -> Unit,
    onRecoveryKey: (String) -> Unit,
    onOpen: () -> Unit,
) {
    val progress = when (restore.step) {
        RestoreStep.CHOOSING -> "Choosing a file…"
        RestoreStep.READING -> "Reading file…"
        RestoreStep.OPENING -> "Opening backup…"
        else -> null
    }
    val file = restore.file
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Title("Open an encrypted backup", heading)
        Secondary("Use the backup file and the Recovery Key you had when you saved it.")
    }
    if (file != null) {
        ChosenFile(file, onChange = onChoose, enabled = restore.step == RestoreStep.KEY)
        val error = state.error.takeIf { state.errorField == Field.RECOVERY_KEY }
        val focus = remember { FocusRequester() }
        LaunchedEffect(restore.step, error) {
            if (restore.step == RestoreStep.KEY) focus.requestFocus()
        }
        RecoveryKeyField(
            value = state.recoveryKey,
            onValue = onRecoveryKey,
            onSubmit = onOpen,
            error = error,
            readOnly = restore.step != RestoreStep.KEY,
            hint = "Use the key from the old kit, even if you just saved a new one.",
            focus = focus,
        )
    }
    Excluded()
    if (file == null) {
        Label(
            value = "Obsidian may lock while you choose a file. Unlock to continue.",
            style = text.support,
            color = colors.textSecondary,
        )
    }
    restore.failure?.let {
        Banner(
            icon = R.drawable.ic_status_danger,
            value = it.message,
            error = true,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
        )
    }
    if (restore.step == RestoreStep.READING || restore.step == RestoreStep.OPENING) StillWorking(restore.step)
    Actions(
        primary = progress ?: if (file == null) "Choose a file" else "Open backup",
        onPrimary = if (file == null) onChoose else onOpen,
        enabled = progress == null && (file == null || state.recoveryKey.length == RECOVERY_KEY_LENGTH),
        busy = progress != null,
        onCancel = onCancel,
    )
}

@Composable
private fun ChosenFile(file: PickedBackup, onChange: () -> Unit, enabled: Boolean) = Row(
    modifier = Modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.spacedBy(Space.small),
    verticalAlignment = Alignment.CenterVertically,
) {
    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.hair)) {
        Label(file.name ?: "Backup file", style = text.secret)
        file.size?.let {
            Label(
                value = Formatter.formatShortFileSize(LocalContext.current, it),
                style = text.support,
                color = colors.textSecondary,
            )
        }
    }
    QuietButton("Change", onChange, enabled = enabled)
}

@Composable
private fun Review(
    restore: RestoreState,
    review: RestoreReview,
    zone: ZoneId,
    heading: FocusRequester,
    onCancel: () -> Unit,
    onAdd: () -> Unit,
) {
    val counts = review.counts
    val adding = restore.step == RestoreStep.ADDING
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Title(
            value = when {
                counts.addsNothing && counts.duplicates == 0 -> "This backup is empty"
                counts.addsNothing -> "Nothing new in this backup"
                restore.recounts > 0 -> "Your vault changed. Review the new numbers."
                else -> "Review the backup"
            },
            focus = heading,
        )
        review.fileName?.let { Label(it, style = text.secret) }
        savedOn(review.savedUnixSeconds, zone)?.let { Secondary("Saved $it") }
        Secondary("Destination: This device only")
    }
    if (!counts.addsNothing) {
        Places(counts)
        if (counts.details.isNotEmpty()) Label(counts.details)
        Secondary(
            "Your personal items go into Personal. Other vaults stay separate. " +
                "Nothing here is removed or overwritten.",
        )
        Secondary("Items you deleted after saving this backup can come back. Items in Trash stay in Trash.")
    } else if (counts.duplicates == 1) {
        Label("The item is already here.")
    } else if (counts.duplicates > 1) {
        Label("All ${grouped(counts.duplicates)} items are already here.")
    }
    Excluded()
    if (adding) StillWorking(restore.step)
    if (counts.addsNothing) {
        PrimaryButton(value = "Done", onClick = onCancel, modifier = Modifier.fillMaxWidth())
    } else {
        Actions(
            primary = if (adding) "Adding items…" else "Add ${counts.headline}",
            onPrimary = onAdd,
            enabled = !adding,
            busy = adding,
            onCancel = onCancel.takeIf { !adding },
        )
    }
}

@Composable
private fun Places(counts: RestoreCounts) {
    if (counts.places.isEmpty()) return
    Column {
        for (place in counts.places) Place(place.name, place.added, place.duplicates)
        if (counts.places.size > 1) Place("Total", counts.added, counts.duplicates)
    }
}

@Composable
private fun Place(name: String, added: Int, duplicates: Int) = FieldRow(
    label = name,
    modifier = Modifier.semantics(mergeDescendants = true) {},
) {
    Label("${grouped(added)} to add · ${grouped(duplicates)} already here")
}

@Composable
private fun Added(counts: RestoreCounts, heading: FocusRequester, onDone: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Title(if (counts.addsNothing) "Nothing left to add" else "${counts.headline} added", heading)
        if (counts.duplicates > 0) {
            val were = if (counts.duplicates == 1) "was" else "were"
            Secondary("${counted(counts.duplicates, "item")} $were already here.")
        }
    }
    val created = counts.created("new ")
    if (counts.added > 0 && created.isNotEmpty()) Label(created.joinToString(" · "))
    if (counts.trashed > 0) {
        val are = if (counts.trashed == 1) "is" else "are"
        Label("${grouped(counts.trashed)} of the added items $are in Trash. This app doesn’t show Trash yet.")
    }
    Secondary("Items may still list attached files. The files aren’t in this backup.")
    Secondary("Shares, organizations and emergency access of the old account did not come back.")
    Excluded()
    PrimaryButton(value = "Done", onClick = onDone, modifier = Modifier.fillMaxWidth())
}

@Composable
private fun Actions(
    primary: String,
    onPrimary: () -> Unit,
    enabled: Boolean,
    busy: Boolean,
    onCancel: (() -> Unit)?,
) = Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
    PrimaryButton(
        value = primary,
        onClick = onPrimary,
        modifier = Modifier.fillMaxWidth(),
        enabled = enabled,
        busy = busy,
    )
    if (onCancel != null) QuietButton("Cancel", onCancel, Modifier.fillMaxWidth())
}

@Composable
private fun Title(value: String, focus: FocusRequester) =
    Heading(value, Modifier.focusRequester(focus).focusable())

@Composable
private fun Secondary(value: String) = Label(value, color = colors.textSecondary)

private fun savedOn(unixSeconds: ULong, zone: ZoneId): String? = runCatching {
    DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)
        .format(Instant.ofEpochSecond(unixSeconds.toLong()).atZone(zone))
}.getOrNull()
