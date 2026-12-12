package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.changedAt
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.Tile
import gg.scala.obsidian.android.ui.component.Toast
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemView
import java.time.ZoneId

private val labels = mapOf(
    "username" to "Username",
    "password" to "Password",
    "url" to "Website",
    "note" to "Note",
    "email" to "Email",
    "totp" to "One-time code",
)

@Composable
fun ItemDetailScreen(
    view: ItemView?,
    notice: String?,
    revealedField: String?,
    revealedValue: String?,
    zone: ZoneId,
    onBack: (() -> Unit)?,
    onEdit: () -> Unit,
    onReveal: (String) -> Unit,
    onCopy: (String, String) -> Unit,
    modifier: Modifier = Modifier,
) = Column(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
    if (view == null) {
        EmptyState(
            title = "No item selected",
            body = "Pick a login on the left to see its fields.",
        )
        return@Column
    }
    TopBar(
        title = view.summary.title,
        back = if (onBack != null) "Items" else null,
        onBack = onBack,
    ) {
        GlyphButton(R.drawable.ic_action_edit, "Edit", onEdit)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.medium, vertical = Space.small),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = Space.small, bottom = Space.medium),
            horizontalArrangement = Arrangement.spacedBy(Space.medium),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Tile(view.summary.title, size = Space.huge, style = text.heading)
            Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
                Label(view.summary.title, style = text.heading)
                Label("Login", style = text.bodySmall, color = colors.textSecondary)
            }
        }
        Toast(notice)
        for (field in view.fields) {
            DetailField(
                field = field,
                revealed = revealedField == field.name,
                revealedValue = revealedValue,
                onReveal = onReveal,
                onCopy = onCopy,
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

@Composable
private fun DetailField(
    field: ItemFieldView,
    revealed: Boolean,
    revealedValue: String?,
    onReveal: (String) -> Unit,
    onCopy: (String, String) -> Unit,
) {
    val label = labels[field.name] ?: field.name
    FieldRow(
        label = label,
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
                )
            }
            GlyphButton(
                icon = R.drawable.ic_action_copy,
                description = "Copy ${label.lowercase()}",
                onClick = { onCopy(field.name, label) },
            )
        },
    ) {
        when {
            !field.concealed -> Label(
                value = field.value.orEmpty(),
                style = if (field.kind == "url") text.body else text.bodyLarge,
                color = colors.textPrimary,
            )
            revealed -> Label(revealedValue.orEmpty(), style = text.secret)
            else -> Label(
                value = "••••••••••",
                style = text.secret,
                color = colors.textSecondary,
            )
        }
    }
}
