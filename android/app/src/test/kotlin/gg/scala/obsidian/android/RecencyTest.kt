package gg.scala.obsidian.android

import java.time.Instant
import java.time.ZoneId
import kotlin.test.Test
import kotlin.test.assertEquals

class RecencyTest {
    private val zone = ZoneId.of("Europe/London")
    private val now = Instant.parse("2026-12-11T09:00:00Z")

    private fun ago(days: Long, hours: Long = 0): ULong =
        now.minusSeconds(days * 86_400 + hours * 3_600).epochSecond.toULong()

    @Test
    fun bucketsFollowTheVaultListHeadings() {
        assertEquals(Recency.TODAY, recencyOf(ago(0, 2), now, zone))
        assertEquals(Recency.LAST_SEVEN_DAYS, recencyOf(ago(3), now, zone))
        assertEquals(Recency.LAST_THIRTY_DAYS, recencyOf(ago(20), now, zone))
        assertEquals(Recency.EARLIER_THIS_YEAR, recencyOf(ago(300), now, zone))
        assertEquals(Recency.OLDER, recencyOf(ago(500), now, zone))
    }

    @Test
    fun yesterdayIsNeverToday() {
        val yesterdayLate = Instant.parse("2026-12-10T23:30:00Z").epochSecond.toULong()
        assertEquals(Recency.LAST_SEVEN_DAYS, recencyOf(yesterdayLate, now, zone))
    }

    @Test
    fun changedAtReadsInTheViewersZone() {
        val stamp = Instant.parse("2026-12-11T09:05:00Z").epochSecond.toULong()
        assertEquals("11 Dec 2026, 09:05", changedAt(stamp, zone))
        assertEquals("11 Dec 2026, 10:05", changedAt(stamp, ZoneId.of("Europe/Berlin")))
    }
}
