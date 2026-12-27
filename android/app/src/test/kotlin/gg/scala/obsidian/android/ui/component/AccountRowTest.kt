package gg.scala.obsidian.android.ui.component

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * @author Luna
 * @date 2026-12-26
 */
class AccountRowTest {
    @Test
    fun theInitialsMatchTheDesktopApp() {
        val initials = mapOf(
            "Mara Demo" to "MD",
            "mara.demo@example.com" to "MD",
            "Mara van Demo" to "MV",
            "élodie" to "É",
            "🦊 Ines" to "🦊I",
            "..." to "?",
        )
        assertEquals(initials.values.toList(), initials.keys.map(::initials))
    }
}
