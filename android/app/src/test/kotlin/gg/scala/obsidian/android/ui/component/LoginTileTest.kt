package gg.scala.obsidian.android.ui.component

import kotlin.test.Test
import kotlin.test.assertEquals

class LoginTileTest {
    @Test
    fun theToneFollowsTheHostThenTheTitleAndMatchesTheOtherApps() {
        val titles = listOf("Example Mail", "Git Forge", "Example Bank", "Homelab", "Zürich", "", "🔑 Keys")
        assertEquals(listOf(1, 1, 2, 2, 2, 0, 3), titles.map { loginTone(null, it) })
        assertEquals(loginTone(null, "Git Forge"), loginTone("GIT forge", "Homelab"))
        assertEquals(loginTone(null, "Homelab"), loginTone("", "Homelab"))
    }
}
