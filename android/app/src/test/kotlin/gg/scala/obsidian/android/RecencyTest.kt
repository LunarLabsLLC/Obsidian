package gg.scala.obsidian.android

import java.time.Instant
import java.time.ZoneId
import kotlin.test.Test
import kotlin.test.assertEquals

class RecencyTest {
    private val zone = ZoneId.of("Europe/London")

    @Test
    fun changedAtReadsInTheViewersZone() {
        val stamp = Instant.parse("2026-12-11T09:05:00Z").epochSecond.toULong()
        assertEquals("11 Dec 2026, 09:05", changedAt(stamp, zone))
        assertEquals("11 Dec 2026, 10:05", changedAt(stamp, ZoneId.of("Europe/Berlin")))
    }
}
