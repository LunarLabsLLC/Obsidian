package gg.scala.obsidian.android

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val changed: DateTimeFormatter = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm")

fun changedAt(updatedUnixSeconds: ULong, zone: ZoneId): String =
    changed.format(Instant.ofEpochSecond(updatedUnixSeconds.toLong()).atZone(zone))
