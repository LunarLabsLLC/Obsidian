package gg.scala.obsidian.android.backup

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream

/**
 * @author Luna
 * @date 2026-12-20
 */
interface BackupDocument {
    fun write(sealed: ByteArray): String?

    fun discardIfEmpty()
}

/**
 * @author Luna
 * @date 2026-12-20
 */
class PickedBackupDocument(
    private val resolver: ContentResolver,
    private val uri: Uri,
) : BackupDocument {
    override fun write(sealed: ByteArray): String? {
        val output = try {
            resolver.openOutputStream(uri, "wt") ?: throw IOException()
        } catch (refused: Exception) {
            discardIfEmpty()
            throw refused
        }
        try {
            output.use {
                it.write(sealed)
                flushToStorage(it)
            }
        } catch (refused: Exception) {
            delete()
            throw refused
        }
        return resolver.displayName(uri)
    }

    override fun discardIfEmpty() {
        val empty = runCatching { resolver.openInputStream(uri)?.use { it.read() == -1 } }
        if (empty.getOrNull() == true) delete()
    }

    private fun flushToStorage(output: OutputStream) {
        output.flush()
        val file = (output as? FileOutputStream)?.fd ?: return
        try {
            Os.fsync(file)
        } catch (refused: ErrnoException) {
            if (refused.errno != OsConstants.EINVAL) throw refused
        }
    }

    private fun delete() {
        runCatching { DocumentsContract.deleteDocument(resolver, uri) }
    }
}

internal fun ContentResolver.displayName(uri: Uri): String? = runCatching {
    query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    }
}.getOrNull()
