package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class VaultSmokeTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val file = File(context.filesDir, "smoke-vault.sqlite")
    private lateinit var session: VaultSession

    @Before
    fun freshVault() {
        file.delete()
        File("${file.path}-wal").delete()
        File("${file.path}-shm").delete()
        session = VaultSession(file.path, "gg.scala.obsidian.smoke")
    }

    @After
    fun closeVault() {
        session.close()
        file.delete()
    }

    @Test
    fun passwordGenerationUsesRustOptionsAcrossUniFfi() {
        val lowercase = session.generate(8, false, false, false)
        val mixed = session.generate(64, true, true, true)
        try {
            assertEquals(8, lowercase.size)
            assertTrue(lowercase.all { it.toInt().toChar() in 'a'..'z' })
            assertEquals(64, mixed.size)
            assertTrue(mixed.any { it.toInt().toChar() in 'a'..'z' })
            assertTrue(mixed.any { it.toInt().toChar() in 'A'..'Z' })
            assertTrue(mixed.any { it.toInt().toChar() in '0'..'9' })
            assertTrue(mixed.any { !it.toInt().toChar().isLetterOrDigit() })
        } finally {
            lowercase.fill(0)
            mixed.fill(0)
        }
    }

    @Test
    fun createAddLockAndUnlockOnDevice() {
        assertFalse(session.exists())

        session.create("correct horse battery staple".toByteArray())
        assertTrue(session.exists())
        assertFalse(session.isLocked())
        assertTrue(session.items(null).isEmpty())

        val vaultId = session.personalVault()
        val itemId = session.saveLogin(
            LoginInput(
                vaultId = vaultId,
                itemId = null,
                title = "Fastmail",
                username = "luna",
                password = "first-password".toByteArray(),
                website = "https://mail.example.com/login",
                note = "",
            ),
        )
        val listed = session.items(null).single()
        assertEquals("Fastmail", listed.title)
        assertEquals("mail.example.com", listed.host)
        assertEquals(listOf("Fastmail"), session.items("mail.example").map { it.title })

        session.lock()
        assertTrue(session.isLocked())
        try {
            session.items(null)
            throw AssertionError("a locked vault listed its items")
        } catch (locked: ObsidianException.Locked) {
            assertTrue(session.isLocked())
        }

        session.unlockWithPassword("correct horse battery staple".toByteArray())
        assertFalse(session.isLocked())
        val view = session.item(vaultId, itemId)
        assertEquals("Fastmail", view.summary.title)
        val password = view.fields.single { it.name == "password" }
        assertTrue(password.concealed)
        assertEquals(null, password.value)
        assertEquals(
            "first-password",
            String(session.reveal(vaultId, itemId, "password"), Charsets.UTF_8),
        )
    }
}
