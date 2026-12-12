package gg.scala.obsidian.android.ui.component

import androidx.compose.ui.text.AnnotatedString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RecoveryKeyGroupsTest {
    @Test
    fun everyCursorPositionSurvivesTheHyphens() {
        for (length in 0..56) {
            val typed = "ABCD".repeat(14).take(length)
            val shown = RecoveryKeyGroups.filter(AnnotatedString(typed))
            assertEquals(typed, shown.text.text.filter(Char::isLetter))
            var last = -1
            for (offset in 0..length) {
                val moved = shown.offsetMapping.originalToTransformed(offset)
                assertTrue(moved > last && moved <= shown.text.length)
                assertEquals(offset, shown.offsetMapping.transformedToOriginal(moved))
                last = moved
            }
            for (offset in 0..shown.text.length) {
                assertTrue(shown.offsetMapping.transformedToOriginal(offset) in 0..length)
            }
        }
    }
}
