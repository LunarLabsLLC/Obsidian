package gg.scala.obsidian.android.backup

import android.content.ContentResolver
import android.net.Uri
import java.io.IOException

internal const val MAX_BACKUP_BYTES = 4_096 + 1_025 * 65_552

/**
 * @author Luna
 * @date 2026-12-20
 */
class PickedBackup(val name: String?, val sealed: ByteArray) {
    val size: Long? get() = sealed.size.toLong().takeIf { it <= MAX_BACKUP_BYTES }
}

internal fun readBackup(resolver: ContentResolver, uri: Uri, limit: Int = MAX_BACKUP_BYTES): PickedBackup {
    val sealed = resolver.openInputStream(uri)?.use { it.readNBytes(limit + 1) } ?: throw IOException()
    return PickedBackup(resolver.displayName(uri), sealed)
}
