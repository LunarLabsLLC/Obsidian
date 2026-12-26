package gg.scala.obsidian.android.vault.account

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.vault.VaultSession
import gg.scala.obsidian.android.vault.createLocal
import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import gg.scala.obsidian.ffi.formatRecoveryKitQr
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * @author Luna
 * @date 2026-12-25
 */
@RunWith(AndroidJUnit4::class)
class AccountVaultTest {
    private val directory =
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "account-vault")
    private val record = File(directory, "vault.sqlite.account")
    private lateinit var session: VaultSession

    @Before
    fun noVault() {
        directory.deleteRecursively()
        directory.mkdirs()
        session = open()
    }

    @After
    fun dropVault() {
        session.close()
        AccountRecord(File(directory, "vault.sqlite").path, "$ALIAS.secret").clear()
        directory.deleteRecursively()
    }

    @Test
    fun anAccountVaultOpensWithThePasswordAloneAfterARestart() {
        val created = session.createAccount(PASSWORD.toByteArray(), SERVER)
        session.confirmRecoveryKey()
        assertFalse(session.hasLocalPassword())
        val stored = record.readText()
        assertFalse(String(created.secretKey) in stored)
        assertFalse(PASSWORD in stored)

        session.close()
        session = open()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.unlockWithPassword("not the password".toByteArray())
        }
        session.unlockWithPassword(PASSWORD.toByteArray())
        assertFalse(session.isLocked())
        assertArrayEquals(created.secretKey, session.secretKey())
        assertEquals(SERVER, session.unfinishedSignUp())
        assertNull(session.syncedServer())
        session.lock()
        assertTrue(session.signUpPending())
        session.unlockWithPassword(PASSWORD.toByteArray())
        assertThrows(ObsidianException.SyncTransport::class.java) { session.finishSignUp(PASSWORD.toByteArray()) }
        assertEquals(SERVER, session.unfinishedSignUp())
        assertNull(session.syncedServer())
    }

    @Test
    fun aVaultMadeBeforeAccountsKeepsOpeningWithoutARecord() {
        session.createLocal(File(directory, "vault.sqlite"), PASSWORD.toByteArray())
        session.confirmRecoveryKey()
        session.close()
        session = open()
        assertTrue(session.exists())
        assertTrue(session.hasLocalPassword())
        session.unlockWithPassword(PASSWORD.toByteArray())
        assertNull(session.secretKey())
        assertFalse(session.signUpPending())
        assertNull(session.unfinishedSignUp())
        assertNull(session.syncedServer())
        assertFalse(record.exists())
    }

    @Test
    fun aRecordOfAnotherAccountIsIgnored() {
        session.createLocal(File(directory, "vault.sqlite"), PASSWORD.toByteArray())
        AccountRecord(File(directory, "vault.sqlite").path, "$ALIAS.secret")
            .write("ab".repeat(16), SERVER, "S1-OTHER".toByteArray())
        session.lock()
        session.unlockWithPassword(PASSWORD.toByteArray())
        assertFalse(session.isLocked())
        assertNull(session.secretKey())
        assertNull(session.syncedServer())
    }

    @Test
    fun anUnreadableSecretKeyIsReportedAndTheRecoveryKeyStillOpensTheVault() {
        session.createAccount(PASSWORD.toByteArray(), SERVER)
        val recoveryKey = session.pendingRecoveryKey()
        session.confirmRecoveryKey()
        session.lock()
        record.writeText(record.readText().replace(Regex("secretKey=.*"), "secretKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        assertThrows(SecretKeyLost::class.java) { session.unlockWithPassword(PASSWORD.toByteArray()) }
        assertTrue(session.isLocked())
        session.unlockWithRecoveryKey(recoveryKey.toByteArray())
        assertFalse(session.isLocked())
    }

    @Test
    fun aRefusedSignInLeavesNoVaultAndNoRecord() {
        val other = otherAccount()
        assertThrows(ObsidianException.SecretKeyMismatch::class.java) {
            session.signInServer(SERVER, "ab".repeat(16), other.secretKey, PASSWORD.toByteArray())
        }
        assertFalse(record.exists())
        assertThrows(ObsidianException.SyncTransport::class.java) {
            session.signInServer(SERVER, other.accountId, other.secretKey, PASSWORD.toByteArray())
        }
        assertFalse(session.exists())
        assertFalse(record.exists())
        assertThrows(ObsidianException.SignInOver::class.java) {
            session.signInHosted(other.accountId, other.secretKey, PASSWORD.toByteArray())
        }
        assertFalse(record.exists())
    }

    @Test
    fun aKitOfAnotherServerIsReadSoThatItsServerCanBeNamed() {
        val created = session.createAccount(PASSWORD.toByteArray(), SERVER)
        val payload = formatRecoveryKitQr(
            created.accountId,
            SERVER,
            created.secretKey,
            session.pendingRecoveryKey().toByteArray(),
        )
        for (server in listOf(session.builtInServer(), SERVER)) {
            val kit = session.readKit(server, payload)
            assertEquals(SERVER, kit.serverUrl)
            assertArrayEquals(created.secretKey, kit.secretKey)
            assertTrue(kit.recoveryKey.all { it == 0.toByte() })
        }
        val own = formatRecoveryKitQr(
            created.accountId,
            session.builtInServer(),
            created.secretKey,
            session.pendingRecoveryKey().toByteArray(),
        )
        assertThrows(ObsidianException.SignInOver::class.java) { session.readKit(session.builtInServer(), own) }
    }

    private fun otherAccount(): AccountCreated {
        val other = VaultSession(File(directory, "other.sqlite").path, "$ALIAS.other", transport = SILENT)
        return try {
            other.createAccount(PASSWORD.toByteArray())
        } finally {
            other.close()
            directory.listFiles { file -> file.name.startsWith("other.sqlite") }?.forEach(File::delete)
        }
    }

    private fun open() = VaultSession(File(directory, "vault.sqlite").path, ALIAS, transport = SILENT)

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.account-vault"
        const val PASSWORD = "correct horse battery staple"
        const val SERVER = "https://vault.example.com"
        val SILENT = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = throw SyncTransportException.Failed()
        }
    }
}
