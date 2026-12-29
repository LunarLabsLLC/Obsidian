package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.NameDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.vaultGlyph
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.VaultIcon

private val iconNames = mapOf(
    VaultIcon.HOME to "Home",
    VaultIcon.BRIEFCASE to "Briefcase",
    VaultIcon.PEOPLE to "People",
    VaultIcon.SERVER to "Server",
    VaultIcon.PLANE to "Plane",
    VaultIcon.VAULT to "Vault",
)

@Composable
fun NameScreen(
    draft: NameDraft,
    canSave: Boolean,
    removesName: Boolean,
    onName: (String) -> Unit,
    onIcon: (VaultIcon) -> Unit,
    onSave: () -> Unit,
    onCancel: () -> Unit,
) {
    val renaming = draft.vaultId != null
    val title = if (renaming) "Rename vault" else "Change name"
    val error = draft.refused ?: "Give the vault a name.".takeIf { renaming && draft.name.isBlank() }
    EditorPage(
        title = title,
        back = "Cancel",
        onBack = onCancel,
        wide = wideWindow(),
        form = true,
        action = {
            PrimaryButton(
                value = if (draft.saving) "Saving" else "Save",
                onClick = onSave,
                modifier = Modifier.fillMaxWidth(),
                enabled = canSave,
                busy = draft.saving,
                icon = R.drawable.ic_action_confirm,
            )
        },
    ) {
        Column {
            Heading(title, style = text.pageTitle)
            Spacer(Modifier.height(Space.large))
            FieldHead("Name")
            FormField(
                label = "Name",
                hint = "Saving removes your name.".takeIf { removesName },
                error = error,
                announceHint = true,
                showLabel = false,
            ) { label ->
                TextInput(
                    value = draft.name,
                    onValue = onName,
                    label = label,
                    placeholder = "For example, Side project".takeIf { renaming },
                    error = error,
                    readOnly = draft.saving,
                    imeAction = ImeAction.Done,
                    onSubmit = onSave,
                )
            }
            if (renaming) {
                FieldHead("Icon", Modifier.padding(top = if (error == null) Space.medium else Space.snug))
                IconPicker(draft.icon, enabled = !draft.saving, onIcon = onIcon)
            }
            if (draft.failure != null) {
                Banner(
                    icon = R.drawable.ic_status_danger,
                    value = draft.failure,
                    modifier = Modifier.padding(top = Space.roomy),
                    error = true,
                    announce = true,
                )
            }
        }
    }
}

@Composable
private fun FieldHead(value: String, modifier: Modifier = Modifier) = Label(
    value = value,
    modifier = modifier.padding(bottom = Space.small),
    style = text.fieldLabel.copy(fontWeight = FontWeight.SemiBold),
)

@Composable
private fun IconPicker(chosen: VaultIcon?, enabled: Boolean, onIcon: (VaultIcon) -> Unit) = FlowRow(
    modifier = Modifier.fillMaxWidth().selectableGroup(),
    horizontalArrangement = Arrangement.SpaceBetween,
) {
    iconNames.forEach { (icon, name) ->
        val selected = icon == chosen
        Box(
            modifier = Modifier
                .size(Sizes.touchTarget)
                .clip(RoundedCornerShape(Radius.xlarge))
                .then(if (selected) Modifier.background(colors.bgSelected) else Modifier)
                .selectable(selected, enabled = enabled, role = Role.RadioButton) { onIcon(icon) },
            contentAlignment = Alignment.Center,
        ) {
            Glyph(vaultGlyph(icon), name, tint = if (selected) colors.textLink else colors.textSecondary)
        }
    }
}
