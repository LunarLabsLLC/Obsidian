package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.available
import gg.scala.obsidian.android.changedAt
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.GroupHead
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.ItemRow
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import java.time.ZoneId

private fun SecurityFindingView.label() = when {
    check == SecurityCheck.BREACHED -> "Breached"
    check == SecurityCheck.REUSED -> "Reused"
    score == 2.toUByte() -> "Fair"
    else -> "Weak"
}

@Composable
internal fun SecurityCheckScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onRetry: () -> Unit,
    onCheck: (BreachPlanView) -> Unit,
    onTurnOff: (BreachPlanView) -> Unit,
    zone: ZoneId,
    onLock: () -> Unit,
    onOpen: (SecurityEntryView) -> Unit,
    modifier: Modifier,
    listState: LazyListState,
) = Column(modifier.fillMaxSize().background(colors.bgSurface)) {
    TopBar(title = "Security check", back = state.itemsBackLabel, onBack = onBack, titleBelowActions = true) {
        GlyphButton(R.drawable.ic_action_lock, "Lock", onLock)
    }
    val report = state.report
    LazyColumn(state = listState) {
        if (report == null) {
            item {
                if (state.securityBusy) EmptyState("Checking passwords…")
                else EmptyState("Couldn’t check passwords") {
                    SecondaryButton("Try again", onRetry)
                }
            }
            return@LazyColumn
        }
        if (report.checked > 0u || state.breachPlan?.consent == BreachConsentState.ON) {
            item { BreachCheck(state, zone, onRetry, onCheck, onTurnOff) }
        }
        if (report.checked == 0u) {
            item { EmptyState("No passwords yet", "Save a login with a password to check it here.") }
            return@LazyColumn
        }
        item {
            Label(
                if (report.entries.isEmpty()) "No weak or reused passwords found on this device."
                else "Obsidian checks for weak and reused passwords on this device.",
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
                    enabled = !state.securityBusy,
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
private fun BreachCheck(
    state: VaultUiState,
    zone: ZoneId,
    onRetry: () -> Unit,
    onCheck: (BreachPlanView) -> Unit,
    onTurnOff: (BreachPlanView) -> Unit,
) {
    val plan = state.breachPlan
    val coverage = state.coverage
    val running = state.runningCheck != null
    val approved = plan?.consent == BreachConsentState.ON
    val enabled = !state.securityBusy && state.draft == null
    val retry = state.breachNotice != null || coverage?.incomplete == true
    var reviewing by remember(plan) { mutableStateOf(false) }
    val status = when {
        plan == null || plan.policyUnknown -> "Breaches weren’t checked. Couldn’t prepare the check."
        plan.refused -> "Obsidian refused the breach source."
        plan.source == null -> "Breach checks are disabled."
        !plan.available -> "This source isn’t supported on this device."
        running -> "Checking… If you lock or turn off checks, one lookup already under way may still be sent. " +
            "Its answer is discarded. No other lookups are sent for this check."
        state.breachNotice != null -> state.breachNotice
        plan.consent == BreachConsentState.OFF -> "Off. Only on-device checks are enabled."
        plan.consent == BreachConsentState.PAUSED -> "Paused. The source changed."
        !approved -> "Not checked. Nothing is sent until you allow it."
        plan.lookups == 0u -> "No passwords to check."
        coverage == null -> "No breach results available."
        coverage.incomplete -> "The last check didn’t finish."
        coverage.lastFinished == null -> "Not checked yet."
        plan.lookups == 1u && coverage.unchecked == 1u -> "1 lookup still needed."
        coverage.unchecked > 0u -> "${coverage.unchecked} of ${plan.lookups} lookups still needed."
        else -> "Last checked ${changedAt(requireNotNull(coverage.lastFinished), zone)}."
    }
    Column(
        Modifier.padding(horizontal = Space.medium, vertical = Space.small),
        verticalArrangement = Arrangement.spacedBy(Space.small),
    ) {
        Heading("Check for leaked passwords", style = text.title)
        if (plan != null && plan.available) {
            val count = if (plan.lookups == 1u) "1 lookup" else "${plan.lookups} lookups"
            Label("Have I Been Pwned · $count", style = text.body)
        }
        Label(
            status,
            Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            style = text.bodySmall,
            color = if (retry || plan?.refused == true) colors.statusWarningFg else colors.textSecondary,
        )
        if (reviewing && plan != null && plan.available && !approved) {
            Label(
                "Obsidian hashes each password on this device. It sends only the first 5 characters of the SHA-1 hash " +
                    "to ${plan.source} and asks for padded replies. It checks for matches here. " +
                    "No passwords or full hashes are sent.",
                style = text.body,
            )
            Label(
                "The service sees your IP address, hash prefixes, lookup times and count. " +
                    "It can tell that the lookups come from Obsidian and recognize repeated hash prefixes. " +
                    "Obsidian remembers your choice for this source. Each check is manual.",
                style = text.bodySmall,
                color = colors.textSecondary,
            )
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.small)) {
            if (!running) {
                when {
                    plan == null || !plan.available -> SecondaryButton("Retry", onRetry, enabled = enabled)
                    plan.lookups == 0u -> Unit
                    approved -> SecondaryButton(if (retry) "Try again" else "Check now", { onCheck(plan) }, enabled = enabled)
                    reviewing -> PrimaryButton("Allow and check", { onCheck(plan) }, enabled = enabled)
                    else -> SecondaryButton("How it works", { reviewing = true }, enabled = enabled)
                }
            }
            if (plan != null && (approved || reviewing || (plan.available && plan.consent != BreachConsentState.OFF))) {
                QuietButton(
                    if (approved) "Turn off" else "Leave off",
                    {
                        reviewing = false
                        onTurnOff(plan)
                    },
                    enabled = !state.securityBusy && (state.draft == null || running),
                )
            }
        }
        Divider()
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
                finding.check == SecurityCheck.BREACHED -> "Found in a list of leaked passwords"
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
                        enabled = !state.securityBusy,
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
