package gg.scala.obsidian.android.backup

import gg.scala.obsidian.ffi.RestoreOutcome
import gg.scala.obsidian.ffi.RestorePreview
import gg.scala.obsidian.ffi.RestoreSummary
import java.text.NumberFormat

/**
 * @author Luna
 * @date 2026-12-20
 */
data class RestorePlace(val name: String, val added: Int, val duplicates: Int)

/**
 * @author Luna
 * @date 2026-12-20
 */
data class RestoreCounts(
    val vaults: Int = 0,
    val folders: Int = 0,
    val added: Int = 0,
    val trashed: Int = 0,
    val duplicates: Int = 0,
    val places: List<RestorePlace> = emptyList(),
) {
    val addsNothing: Boolean get() = added == 0 && vaults == 0 && folders == 0

    val headline: String
        get() = if (added > 0) counted(added, "item") else created("").joinToString(" and ")

    val details: String
        get() = (created("new ") + listOfNotNull(trash())).joinToString(" · ")

    fun created(prefix: String): List<String> = listOfNotNull(
        counted(vaults, "${prefix}vault").takeIf { vaults > 0 },
        counted(folders, "${prefix}folder").takeIf { folders > 0 },
    )

    private fun trash(): String? = when {
        trashed == 0 -> null
        added == 1 -> "The item goes to Trash"
        trashed == added -> "All ${grouped(added)} items go to Trash"
        else -> "${grouped(trashed)} of the ${grouped(added)} items ${if (trashed == 1) "goes" else "go"} to Trash"
    }
}

/**
 * @author Luna
 * @date 2026-12-20
 */
data class RestoreReview(
    val ticket: String,
    val fileName: String?,
    val savedUnixSeconds: ULong,
    val counts: RestoreCounts,
)

internal fun grouped(number: Int): String = NumberFormat.getIntegerInstance().format(number)

internal fun counted(number: Int, noun: String): String =
    "${grouped(number)} $noun${if (number == 1) "" else "s"}"

internal fun RestorePreview.review(fileName: String?) =
    RestoreReview(ticket, fileName, createdUnixSeconds, summary.counts())

internal fun RestoreSummary.counts() = RestoreCounts(
    vaults = vaultsCreated.toInt(),
    folders = foldersCreated.toInt(),
    added = added.toInt(),
    trashed = addedInTrash.toInt(),
    duplicates = duplicates.toInt(),
    places = items.groupBy { it.vaultId }.values.map { held ->
        val added = held.count { it.outcome == RestoreOutcome.ADDED }
        RestorePlace(held.first().vaultName, added, held.size - added)
    },
)
