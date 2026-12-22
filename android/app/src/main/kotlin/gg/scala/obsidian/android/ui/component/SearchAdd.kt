package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.brand.Seam
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.colors

@Composable
fun SearchAdd(
    query: String,
    onSearch: (String) -> Unit,
    onAdd: () -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    readOnly: Boolean = false,
) = Box(modifier) {
    TextInput(
        value = query,
        onValue = onSearch,
        label = "Search",
        readOnly = readOnly,
        placeholder = placeholder,
        filled = true,
        imeAction = ImeAction.Search,
        leading = { Glyph(R.drawable.ic_action_search, null, tint = colors.textTertiary) },
        trailing = { Spacer(Modifier.width(Sizes.keyCap)) },
    )
    Box(Modifier.matchParentSize(), contentAlignment = Alignment.CenterEnd) {
        Box(
            modifier = Modifier
                .width(Sizes.keyCap)
                .fillMaxHeight()
                .clip(RoundedCornerShape(topEnd = Radius.key, bottomEnd = Radius.key))
                .clickable(onClickLabel = "New login", role = Role.Button) { onAdd() },
            contentAlignment = Alignment.Center,
        ) {
            Seam(colors.textPrimary, Modifier.matchParentSize())
            Glyph(R.drawable.ic_action_add, "New login", size = Sizes.iconLarge, tint = colors.bgSurface)
        }
    }
}
