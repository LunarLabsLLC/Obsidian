package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.GroupHead
import gg.scala.obsidian.android.ui.component.ItemRow
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView

private fun SecurityFindingView.label() = when {
    check == SecurityCheck.REUSED -> "Reused"
    score == 2.toUByte() -> "Fair"
    else -> "Weak"
}

@Composable
internal fun SecurityCheckScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onRetry: () -> Unit,
    onLock: () -> Unit,
    onOpen: (SecurityEntryView) -> Unit,
    modifier: Modifier,
    listState: LazyListState,
) = Column(modifier.fillMaxSize().background(colors.bgSurface)) {
    TopBar(title = "Security check", back = "All items", onBack = onBack, titleBelowActions = true) {
        GlyphButton(R.drawable.ic_action_lock, "Lock", onLock)
    }
    val report = state.report
    LazyColumn(state = listState) {
        if (report == null) {
            item {
                if (state.busy) EmptyState("Checking passwords…")
                else EmptyState("Couldn’t check passwords") {
                    SecondaryButton("Try again", onRetry)
                }
            }
            return@LazyColumn
        }
        if (report.checked == 0u) {
            item { EmptyState("No passwords yet", "Save a login with a password to check it here.") }
            return@LazyColumn
        }
        if (report.entries.isEmpty()) {
            item { EmptyState("No weak or reused passwords found", "Breaches weren’t checked.") }
            return@LazyColumn
        }
        item {
            Label(
                "Checked on this device. No breach check.",
                Modifier.padding(horizontal = Space.medium, vertical = Space.small),
                style = text.bodySmall,
                color = colors.textSecondary,
            )
        }
        val selected = state.securityEntry
        val groups = report.entries.groupBy { entry -> entry.findings.all { it.dismissed } }
        for ((dismissed, entries) in groups) {
            item { GroupHead(if (dismissed) "Dismissed" else "Needs attention") }
            items(entries, key = { it.vaultId + ":" + it.itemId }) { entry ->
                ItemRow(
                    title = entry.title,
                    subtitle = entry.subtitle,
                    selected = selected === entry,
                    enabled = !state.busy,
                    onClick = { onOpen(entry) },
                ) {
                    val tint = if (dismissed) colors.textSecondary else colors.statusWarningFg
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(Space.tiny),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (!dismissed) Glyph(R.drawable.ic_status_warning, null, size = Space.medium, tint = tint)
                        val shown = entry.findings.filter { it.dismissed == dismissed }
                        Label(shown.joinToString(" · ") { it.label() }, style = text.label, color = tint)
                    }
                }
            }
        }
    }
}

@Composable
internal fun PasswordFindings(state: VaultUiState, onToggle: (SecurityFindingView) -> Unit) {
    val entry = state.securityEntry ?: return
    if (!entry.editable) {
        Label("Read-only vault", style = text.bodySmall, color = colors.textSecondary)
    }
    for (finding in entry.findings) {
        val action = if (finding.dismissed) "Show again" else "Dismiss"
        FieldRow(
            label = when {
                finding.dismissed -> "Dismissed"
                finding.check == SecurityCheck.REUSED -> "Also used in another item"
                finding.score == 2.toUByte() -> "Could be guessed with enough tries"
                else -> "Easy to guess"
            },
            actions = {
                if (entry.editable) {
                    QuietButton(
                        action,
                        onClick = { onToggle(finding) },
                        modifier = Modifier.semantics { contentDescription = "$action: ${finding.label()} password" },
                        enabled = !state.busy,
                    )
                }
            },
        ) {
            Label(
                "${finding.label()} password",
                color = if (finding.dismissed) colors.textSecondary else colors.statusWarningFg,
            )
        }
    }
    if (state.canEditDetail && entry.findings.any { !it.dismissed }) {
        val site = entry.host ?: "the website"
        Label(
            "Change it on $site, then save the new one here with Edit.",
            Modifier.padding(vertical = Space.snug),
            style = text.bodySmall,
        )
    }
}
