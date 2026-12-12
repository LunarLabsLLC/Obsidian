package gg.scala.obsidian.android.vault

import kotlin.test.Test
import kotlin.test.assertEquals

class RecoveryKeyCharactersTest {
    @Test
    fun aPastedKeyKeepsOnlyItsCharacters() {
        assertEquals("ABCDEFGH", recoveryKeyCharacters(" abcd-efgh\r\n\t"))
        assertEquals("0011", recoveryKeyCharacters("oOiL"))
        assertEquals("V", recoveryKeyCharacters("uUv!é"))
    }

    @Test
    fun aKeyStopsAtItsLength() {
        val key = "ABCD".repeat(14)
        assertEquals(key, recoveryKeyCharacters(key.chunked(4).joinToString("-") + "-9"))
    }
}
