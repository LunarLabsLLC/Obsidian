package gg.scala.obsidian.android.backup

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException

/**
 * @author Luna
 * @date 2026-12-20
 */
@RunWith(AndroidJUnit4::class)
class PickedBackupTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val source = File(context.cacheDir, "picked-restore-test")
    private val uri = Uri.fromFile(source)

    @After
    fun removeSource() {
        source.delete()
    }

    @Test
    fun readingStopsOneByteOverTheLimitAndNeedsNoExtension() {
        val bytes = ByteArray(64) { it.toByte() }
        source.writeBytes(bytes)
        assertEquals(11, readBackup(context.contentResolver, uri, limit = 10).sealed.size)
        val whole = readBackup(context.contentResolver, uri)
        assertArrayEquals(bytes, whole.sealed)
        assertEquals(64L, whole.size)
        assertNull(PickedBackup(null, ByteArray(MAX_BACKUP_BYTES + 1)).size)
    }

    @Test
    fun aFileThatIsGoneIsNotRead() {
        assertThrows(IOException::class.java) { readBackup(context.contentResolver, uri) }
    }
}
