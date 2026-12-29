package gg.scala.obsidian.android.backup

import java.time.LocalDate

enum class BackupStep {
    READY,
    NO_KEY,
    KEY_PENDING,
    KEY_UNCHECKED,
    MAKING,
    SEALED,
    CHOOSING,
    WRITING,
    SAVED,
}

enum class BackupFailure(val message: String) {
    KEY_UNCONFIRMED_ELSEWHERE("Confirm the new Recovery Key on the device that replaced it, then sync both devices before saving a backup."),
    NOT_MADE("Couldn’t make the backup. Try again."),
    NOT_WRITTEN("Couldn’t save the file here."),
}

/**
 * @author Luna
 * @date 2026-12-20
 */
data class BackupState(
    val step: BackupStep = BackupStep.READY,
    val failure: BackupFailure? = null,
    val fileName: String? = null,
)

internal fun backupFileName(today: LocalDate): String = "obsidian-backup-$today.obsidian"
