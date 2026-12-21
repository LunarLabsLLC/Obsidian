package gg.scala.obsidian.android.backup

import gg.scala.obsidian.ffi.ObsidianException

enum class RestoreStep {
    FILE,
    CHOOSING,
    READING,
    KEY,
    OPENING,
    REVIEW,
    ADDING,
    DONE,
}

enum class RestoreFailure(val message: String) {
    UNREADABLE("Couldn’t read this file. Choose it again."),
    NOT_OPENED("Couldn’t open the backup. Try again."),
    NEWER("Update Obsidian to open this backup."),
    VAULT_LIMIT("This backup would exceed the account’s vault limit."),
    LINKED(RESTORE_LINKED),
    NOT_ADDED("Couldn’t finish restoring. Check the vault before trying again."),
    INTERRUPTED("Check your vault, then reopen the backup to see what’s left."),
    ;

    companion object {
        fun of(refused: ObsidianException, otherwise: RestoreFailure): RestoreFailure = when (refused) {
            is ObsidianException.BackupNewer -> NEWER
            is ObsidianException.VaultLimit -> VAULT_LIMIT
            is ObsidianException.SyncRequired -> LINKED
            else -> otherwise
        }
    }
}

/**
 * @author Luna
 * @date 2026-12-20
 */
data class RestoreState(
    val step: RestoreStep = RestoreStep.FILE,
    val failure: RestoreFailure? = null,
    val file: PickedBackup? = null,
    val review: RestoreReview? = null,
    val recounts: Int = 0,
    val added: RestoreCounts? = null,
)

internal const val RESTORE_LINKED =
    "Opening a backup isn’t available yet while this vault syncs with a server."
