package gg.scala.obsidian.android.ui

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * @author Luna
 * @date 2026-12-23
 */
class KeyboardShareTest {
    @Test
    fun followsTheKeyboardBothWays() {
        assertEquals(0f, keyboardShare(height = 0, from = 0, to = 800))
        assertEquals(0.25f, keyboardShare(height = 200, from = 0, to = 800))
        assertEquals(0.25f, keyboardShare(height = 200, from = 800, to = 0))
    }

    @Test
    fun restsFullyOpenOrClosed() {
        assertEquals(0f, keyboardShare(height = 0, from = 0, to = 0))
        assertEquals(1f, keyboardShare(height = 800, from = 800, to = 800))
        assertEquals(1f, keyboardShare(height = 800, from = 0, to = 0))
    }

    @Test
    fun aKeyboardThatOnlyChangesHeightCountsAsOpen() {
        assertEquals(1f, keyboardShare(height = 700, from = 600, to = 800))
    }
}
