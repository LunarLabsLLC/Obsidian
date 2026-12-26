package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachOutcome
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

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
    fun passwordChecksRoundTripThroughTheStoreAndFollowPasswordChanges() {
        session.create("correct horse battery staple".toByteArray())
        session.confirmRecoveryKey()
        val vault = session.personalVault()
        val input = LoginInput(vault, null, "Shop", "", "123456".toByteArray(), "", "")
        val id = session.saveLogin(input)
        session.saveLogin(input.copy(title = "Mail", password = "123456".toByteArray()))
        val plan = session.breachPlan()
        assertEquals("https://api.pwnedpasswords.com", plan.source)
        assertEquals(1u, plan.lookups)
        assertEquals(BreachConsentState.PENDING, plan.consent)
        val approved = session.setBreachConsent(plan, true)
        assertEquals(BreachConsentState.ON, approved.consent)
        assertEquals(1u, session.securityReportWithBreachCoverage().breach!!.unchecked)
        assertEquals(BreachConsentState.OFF, session.setBreachConsent(approved, false).consent)
        fun findings() = session.securityReportWithBreachCoverage().report.entries.single { it.itemId == id }.findings
        assertEquals(2u, session.securityReportWithBreachCoverage().report.checked)
        assertEquals(setOf(SecurityCheck.WEAK, SecurityCheck.REUSED), findings().map { it.check }.toSet())
        assertEquals(setOf(SecurityCheck.REUSED), session.flaggedItems().map { it.check }.toSet())
        assertEquals(2, session.flaggedItems().size)
        session.dismissFinding(vault, id, SecurityCheck.WEAK)
        session.lock()
        try {
            session.securityReportWithBreachCoverage()
            throw AssertionError("a locked vault returned a report")
        } catch (locked: ObsidianException.Locked) {
            assertTrue(session.isLocked())
        }
        session.unlockWithPassword("correct horse battery staple".toByteArray())
        assertEquals(listOf(SecurityCheck.WEAK), findings().filter { it.dismissed }.map { it.check })
        session.showFinding(vault, id, SecurityCheck.WEAK)
        assertTrue(findings().none { it.dismissed })
        session.dismissFinding(vault, id, SecurityCheck.WEAK)
        session.saveLogin(input.copy(itemId = id, password = "abc".toByteArray()))
        assertEquals(SecurityCheck.WEAK, findings().single().check)
        assertFalse(findings().single().dismissed)
    }

    @Test
    fun manualLookupsNeedApprovalAndKeepOnlyCurrentAnswers() {
        val password = "correct horse battery staple"
        session.create(password.toByteArray())
        session.confirmRecoveryKey()
        val vault = session.personalVault()
        val login = LoginInput(vault, null, "Shop", "", "password".toByteArray(), "", "")
        val id = session.saveLogin(login)
        session.saveLogin(login.copy(title = "Mail", password = "1234".toByteArray()))
        session.lock()
        val offline = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = error("Unexpected account request")
        }
        fun reopen() = ObsidianStore(file.path).apply { unlock(Credential.Password(password.toByteArray())) }
        var store = reopen()
        try {
            ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { server ->
                val source = "http://127.0.0.1:${server.localPort}"
                fun plan() = store.breachPlan(source, offline)
                fun consent(allow: Boolean) =
                    store.setBreachConsent(source, source.takeIf { allow }, plan().generation, offline)
                fun start() = FutureTask {
                    runCatching { store.runBreachCheck(source, source, plan().generation, offline) }
                }.also { thread { it.run() } }
                fun answer(prefix: String, body: String, during: () -> Unit = {}) {
                    server.soTimeout = 5000
                    server.accept().use { socket ->
                        socket.soTimeout = 5000
                        val reader = socket.getInputStream().bufferedReader()
                        assertEquals("GET /range/$prefix HTTP/1.1", reader.readLine())
                        val headers = generateSequence { reader.readLine() }.takeWhile { it.isNotEmpty() }.toList()
                        assertTrue(headers.any { it.equals("add-padding: true", ignoreCase = true) })
                        assertTrue(headers.any { it.equals("user-agent: obsidian-native", ignoreCase = true) })
                        during()
                        val response = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        socket.getOutputStream().write(response.toByteArray())
                    }
                }
                fun report() = store.securityReportWithBreachCoverage()
                val hit = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n"
                assertEquals(BreachConsentState.PENDING, plan().consent)
                assertEquals(2u, plan().lookups)
                assertTrue(start().get(5, TimeUnit.SECONDS).exceptionOrNull() is ObsidianException.NotAllowed)
                consent(true)
                server.soTimeout = 200
                assertThrows(SocketTimeoutException::class.java) { server.accept().close() }

                val partial = start()
                answer("5BAA6", hit)
                answer("7110E", "unusable")
                assertEquals(BreachOutcome.PARTIAL, partial.get(5, TimeUnit.SECONDS).getOrThrow().outcome)
                assertTrue(report().breach!!.incomplete)
                assertEquals(1u, report().breach!!.unchecked)
                val complete = start()
                answer("5BAA6", hit)
                answer("7110E", "DA4D09E062AA5E4A390B0A572AC0D2C0221:0\r\n")
                assertEquals(BreachOutcome.COMPLETED, complete.get(5, TimeUnit.SECONDS).getOrThrow().outcome)
                store.close()
                store = reopen()
                assertEquals(BreachConsentState.ON, plan().consent)
                val coverage = report().breach!!
                assertEquals(source, coverage.source)
                assertEquals(0u, coverage.unchecked)
                assertTrue(!coverage.incomplete && coverage.lastFinished != null)
                fun findings() = report().report.entries.single { it.itemId == id }.findings
                fun breach() = findings().single { it.check == SecurityCheck.BREACHED }
                assertFalse(breach().dismissed)
                store.dismissFinding(vault, id, SecurityCheck.BREACHED)
                assertTrue(breach().dismissed)
                assertFalse(findings().single { it.check == SecurityCheck.WEAK }.dismissed)
                store.showFinding(vault, id, SecurityCheck.BREACHED)
                assertFalse(breach().dismissed)

                val edited = start()
                answer("5BAA6", hit) {
                    store.saveLogin(login.copy(itemId = id, password = "abc".toByteArray()))
                }
                answer("7110E", "DA4D09E062AA5E4A390B0A572AC0D2C0221:0\r\n")
                edited.get(5, TimeUnit.SECONDS).getOrThrow()
                assertEquals(1u, report().breach!!.unchecked)
                assertTrue(findings().none { it.check == SecurityCheck.BREACHED })

                val stopped = start()
                answer("7110E", hit) { consent(false) }
                assertTrue(stopped.get(5, TimeUnit.SECONDS).exceptionOrNull() is ObsidianException.NotAllowed)
                assertEquals(null, report().breach)
                consent(true)
                val previous = plan()
                val locked = start()
                answer("7110E", hit) { store.lock() }
                assertTrue(locked.get(5, TimeUnit.SECONDS).exceptionOrNull() is ObsidianException.Locked)
                server.soTimeout = 200
                assertThrows(SocketTimeoutException::class.java) { server.accept().close() }
                store.unlock(Credential.Password(password.toByteArray()))
                assertThrows(ObsidianException.Locked::class.java) {
                    store.runBreachCheck(source, source, previous.generation, offline)
                }
                assertEquals(2u, report().breach!!.unchecked)
            }
        } finally {
            store.close()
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
