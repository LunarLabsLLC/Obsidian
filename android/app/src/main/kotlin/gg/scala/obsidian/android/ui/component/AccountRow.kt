package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.text
import java.util.Locale

private val ROW_HEIGHT = 42.dp
private val AVATAR = 36.dp
private val INITIALS = 13.dp
private val AVATAR_BACK = Color(0xFFE5DFFC)
private val AVATAR_INK = Color(0xFF473584)
private val NAME_BREAKS = Regex("[.\\-_\\s]+")

internal fun initials(name: String): String = name.substringBefore('@')
    .split(NAME_BREAKS)
    .filter(String::isNotEmpty)
    .take(2)
    .joinToString("") { it.take(Character.charCount(it.codePointAt(0))) }
    .ifEmpty { "?" }
    .uppercase(Locale.ROOT)

@Composable
internal fun AccountRow(name: String) = Row(
    modifier = Modifier
        .fillMaxWidth()
        .padding(top = Space.small, bottom = Space.xlarge)
        .heightIn(min = ROW_HEIGHT)
        .clearAndSetSemantics { contentDescription = "Account: $name" },
    horizontalArrangement = Arrangement.spacedBy(Space.medium),
    verticalAlignment = Alignment.CenterVertically,
) {
    Box(Modifier.size(AVATAR).background(AVATAR_BACK, CircleShape), contentAlignment = Alignment.Center) {
        val size = with(LocalDensity.current) { INITIALS.toSp() }
        Label(
            value = initials(name),
            style = text.bodySmall.copy(fontSize = size, lineHeight = size, fontWeight = FontWeight.Bold),
            color = AVATAR_INK,
            maxLines = 1,
        )
    }
    Label(name, Modifier.weight(1f), text.bodyLarge)
}
