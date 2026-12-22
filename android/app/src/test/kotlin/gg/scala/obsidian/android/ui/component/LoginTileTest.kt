package gg.scala.obsidian.android.ui.component

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

import gg.scala.obsidian.android.R

class LoginTileTest {
    @Test
    fun theToneFollowsTheHostThenTheTitleAndMatchesTheOtherApps() {
        val titles = listOf("Example Mail", "Git Forge", "Example Bank", "Homelab", "Zürich", "", "🔑 Keys")
        assertEquals(listOf(1, 1, 2, 2, 2, 0, 3), titles.map { loginTone(null, it) })
        assertEquals(loginTone(null, "Git Forge"), loginTone("GIT forge", "Homelab"))
        assertEquals(loginTone(null, "Homelab"), loginTone("", "Homelab"))
    }

    @Test
    fun aKnownHostGetsItsPictureAndAnyOtherKeepsItsLetter() {
        val pictures = mapOf(
            "mail.example.com" to R.drawable.tile_mail,
            "GitHub.com" to R.drawable.tile_code,
            "my-shop.example" to R.drawable.tile_shop,
            "first.examplebank.com" to R.drawable.tile_bank,
            "work.example" to R.drawable.tile_works,
            "tv.example" to R.drawable.tile_video,
        )
        assertEquals(pictures.values.toList(), pictures.keys.map(::loginPicture))
        listOf(null, "", "example.com", "mailbox.example", "bankruptcy.example").forEach { assertNull(loginPicture(it)) }
    }
}
