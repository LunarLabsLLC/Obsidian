package gg.scala.obsidian.android.backup

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException

/**
 * @author Luna
 * @date 2026-12-20
 */
@RunWith(AndroidJUnit4::class)
class PickedBackupDocumentTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val target = File(context.cacheDir, "picked-backup-test")
    private val document = PickedBackupDocument(context.contentResolver, Uri.fromFile(target))

    @After
    fun removeTarget() {
        target.deleteRecursively()
    }

    @Test
    fun writesTheCompleteBackupToTheNewDocument() {
        assertTrue(target.createNewFile())
        val sealed = byteArrayOf(1, 2, 3)
        document.write(sealed)
        assertArrayEquals(sealed, target.readBytes())
    }

    @Test
    fun aLocationThatRefusesTheWriteIsNotReportedAsSaved() {
        assertTrue(target.mkdirs())
        assertThrows(IOException::class.java) { document.write(byteArrayOf(1)) }
    }
}
