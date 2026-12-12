package gg.scala.obsidian.android.ui.component

import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation

private const val GROUP = 4
private const val BREAKABLE_HYPHEN = "-\u200B"
private const val SHOWN_GROUP = GROUP + BREAKABLE_HYPHEN.length

fun breakingAfterHyphens(recoveryKey: String): String = recoveryKey.replace("-", BREAKABLE_HYPHEN)

/**
 * @author Luna
 * @date 2026-12-12
 */
object RecoveryKeyGroups : VisualTransformation {
    override fun filter(text: AnnotatedString) = TransformedText(
        AnnotatedString(text.text.chunked(GROUP).joinToString(BREAKABLE_HYPHEN)),
        object : OffsetMapping {
            override fun originalToTransformed(offset: Int): Int =
                offset + (offset - 1).coerceAtLeast(0) / GROUP * BREAKABLE_HYPHEN.length

            override fun transformedToOriginal(offset: Int): Int =
                offset / SHOWN_GROUP * GROUP + (offset % SHOWN_GROUP).coerceAtMost(GROUP)
        },
    )
}
