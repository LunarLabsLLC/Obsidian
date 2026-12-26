package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * @author Luna
 * @date 2026-12-20
 */
@RunWith(AndroidJUnit4::class)
class VaultSessionBackupTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val directory = File(context.filesDir, "backup-session-test")
    private var requests = 0
    private lateinit var source: VaultSession
    private lateinit var target: VaultSession

    private val unusedTransport = object : SyncTransport {
        override fun send(request: SyncRequest): SyncResponse {
            requests++
            throw SyncTransportException.Failed()
        }
    }

    @Before
    fun freshVaults() {
        directory.deleteRecursively()
        assertTrue(directory.mkdirs())
        source = session("source")
        target = session("target")
    }

    @After
    fun closeVaults() {
        source.close()
        target.close()
        directory.deleteRecursively()
    }

    @Test
    fun aBackupNeedsAConfirmedRecoveryKeyAndAnOpenVault() {
        source.createLocal(file("source"), PASSWORD.toByteArray())
        assertThrows(ObsidianException.NotAllowed::class.java) { source.createBackup() }
        source.confirmRecoveryKey()
        assertTrue(source.createBackup().isNotEmpty())
        source.lock()
        assertThrows(ObsidianException.Locked::class.java) { source.createBackup() }
    }

    @Test
    fun aLocalRestoreOpensWithTheOldKeyAndAddsItsItemsOnceWithoutTheTransport() {
        val oldKey = create(source)
        val backup = sealedBackup()
        val ownKey = create(target)
        assertThrows(ObsidianException.BackupUnopened::class.java) { target.previewRestore(backup, ownKey) }

        val preview = target.previewRestore(backup, oldKey)
        assertEquals(1u, preview.summary.added)
        assertFalse(preview.addsVaultsToServer)
        assertTrue(target.items(null).isEmpty())
        assertThrows(ObsidianException.NoPendingRestore::class.java) { target.applyRestore("stale") }

        assertEquals(preview.summary, target.applyRestore(preview.ticket))
        assertEquals(listOf("Example Mail"), target.items(null).map { it.title })
        assertThrows(ObsidianException.NoPendingRestore::class.java) { target.applyRestore(preview.ticket) }

        val again = target.previewRestore(backup, oldKey)
        assertEquals(0u, again.summary.added)
        assertEquals(1u, again.summary.duplicates)
        assertEquals(0, requests)
    }

    @Test
    fun aChangedVaultIsRecountedBeforeItIsRestored() {
        val oldKey = create(source)
        val backup = sealedBackup()
        create(target)
        val preview = target.previewRestore(backup, oldKey)
        saveLogin(target, "Changed since")

        assertThrows(ObsidianException.RestoreOutdated::class.java) { target.applyRestore(preview.ticket) }
        assertThrows(ObsidianException.RestoreOutdated::class.java) { target.applyRestore(preview.ticket) }
        assertThrows(ObsidianException.NoPendingRestore::class.java) { target.recountRestore("stale") }
        val recounted = target.recountRestore(preview.ticket)
        assertEquals(preview.ticket, recounted.ticket)
        assertEquals(1u, target.applyRestore(recounted.ticket).added)
        assertEquals(2, target.items(null).size)
    }

    @Test
    fun cancellingOrLockingDropsTheOpenedBackup() {
        val oldKey = create(source)
        val backup = sealedBackup()
        create(target)
        val cancelled = target.previewRestore(backup, oldKey)
        target.cancelRestore()
        assertThrows(ObsidianException.NoPendingRestore::class.java) { target.recountRestore(cancelled.ticket) }

        val locked = target.previewRestore(backup, oldKey)
        target.lock()
        assertThrows(ObsidianException.Locked::class.java) { target.previewRestore(backup, oldKey) }
        assertThrows(ObsidianException.Locked::class.java) { target.recountRestore(locked.ticket) }
        assertThrows(ObsidianException.Locked::class.java) { target.cancelRestore() }
        assertThrows(ObsidianException.Locked::class.java) { target.applyRestore(locked.ticket) }
        target.unlockWithPassword(PASSWORD.toByteArray())
        assertThrows(ObsidianException.NoPendingRestore::class.java) { target.applyRestore(locked.ticket) }
        assertTrue(target.items(null).isEmpty())
    }

    private fun session(name: String) = VaultSession(
        path = file(name).path,
        keyAlias = "gg.scala.obsidian.backup.test.$name",
        transport = unusedTransport,
    )

    private fun file(name: String) = File(directory, "$name.sqlite")

    private fun create(session: VaultSession): ByteArray {
        val file = file(if (session === source) "source" else "target")
        val recoveryKey = session.createLocal(file, PASSWORD.toByteArray()).toByteArray()
        session.confirmRecoveryKey()
        return recoveryKey
    }

    private fun sealedBackup(): ByteArray {
        saveLogin(source, "Example Mail")
        return source.createBackup()
    }

    private fun saveLogin(session: VaultSession, title: String) {
        session.saveLogin(
            LoginInput(session.personalVault(), null, title, "mara", "synthetic password".toByteArray(), "", ""),
        )
    }

    private companion object {
        const val PASSWORD = "correct horse battery staple 42"
    }
}
