package gg.scala.obsidian.android

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit

/**
 * @author Luna
 * @date 2026-12-11
 */
enum class Recency(val heading: String) {
    TODAY("Today"),
    LAST_SEVEN_DAYS("Last 7 days"),
    LAST_THIRTY_DAYS("Last 30 days"),
    EARLIER_THIS_YEAR("Earlier this year"),
    OLDER("Older"),
}

private val changed: DateTimeFormatter = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm")

fun recencyOf(updatedUnixSeconds: ULong, now: Instant, zone: ZoneId): Recency {
    val then = Instant.ofEpochSecond(updatedUnixSeconds.toLong()).atZone(zone)
    val today = now.atZone(zone)
    val days = ChronoUnit.DAYS.between(then.toLocalDate(), today.toLocalDate())
    return when {
        then.toLocalDate() == today.toLocalDate() -> Recency.TODAY
        days < 7 -> Recency.LAST_SEVEN_DAYS
        days < 30 -> Recency.LAST_THIRTY_DAYS
        then.year == today.year -> Recency.EARLIER_THIS_YEAR
        else -> Recency.OLDER
    }
}

fun changedAt(updatedUnixSeconds: ULong, zone: ZoneId): String =
    changed.format(Instant.ofEpochSecond(updatedUnixSeconds.toLong()).atZone(zone))
