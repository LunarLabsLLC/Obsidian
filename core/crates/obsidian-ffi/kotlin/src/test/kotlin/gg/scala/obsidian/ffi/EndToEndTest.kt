package gg.scala.obsidian.ffi

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private const val SERVER = "https://sync.example/obsidian"

private const val SERVER_INFO_CBOR_HEX =
    "a6617601666c696d697473a76a6d61785f7661756c747318646b6d61785f6465766963657318326b6d61785f72" +
        "65636f7264731927106b6d61785f726571756573741a002000006b6d61785f73746f726167651a0320000" +
        "06c6d61785f656e76656c6f70651a00010000706d61785f6d61696c626f785f626c6f621a000100006876" +
        "657273696f6e738201026b726563656970745f6b65795820e2fe2a39b7326642827d6d82d497622cd6c29" +
        "7fe78270eaa436b01f086b6f3cb6b7369676e75705f6d6f6465646f70656e7570616972696e675f636f6d" +
        "6d69745f72657665616cf5"

private fun decodeHex(text: String): ByteArray =
    ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/**
 * @author Luna
 * @date 2026-11-28
 */
class SoftwareDeviceKey : WrappingKey {
    private val random = SecureRandom()
    private val secret = SecretKeySpec(ByteArray(32).also(random::nextBytes), "AES")
    var wraps = 0
        private set
    var unwraps = 0
        private set

    fun takeCalls(): Pair<Int, Int> = Pair(wraps, unwraps).also {
        wraps = 0
        unwraps = 0
    }

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray {
        wraps++
        val iv = ByteArray(IV_LEN).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad)
        try {
            return iv + cipher.doFinal(key)
        } finally {
            key.fill(0)
        }
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray {
        unwraps++
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Failed()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
        cipher.updateAAD(aad)
        try {
            return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
        } catch (error: AEADBadTagException) {
            throw DeviceKeyException.Invalidated()
        }
    }

    override fun protectionLevel(): ProtectionLevel = ProtectionLevel.SOFTWARE

    private companion object {
        const val IV_LEN = 12
        const val TAG_BITS = 128
    }
}

/**
 * @author Luna
 * @date 2026-11-28
 */
class EndToEndTest {
    private val directory = Files.createTempDirectory("obsidian-ffi-kotlin")

    @AfterTest
    fun cleanUp() {
        directory.toFile().deleteRecursively()
    }

    @Test
    fun pairingInstallsNothingBeforeTheMasterPasswordWasChecked() {
        var requests = 0
        val transport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse {
                if (request.url == "$SERVER/v1/info") {
                    assertEquals(SyncMethod.GET, request.method)
                    return SyncResponse(200u, decodeHex(SERVER_INFO_CBOR_HEX))
                }
                requests++
                assertEquals(SyncMethod.GET, request.method)
                assertTrue(request.url.startsWith("$SERVER/v1/mailboxes/"))
                assertTrue(request.body.isEmpty())
                assertEquals(null, request.proof)
                request.mailboxReadSecret!!.fill(0)
                return SyncResponse(404u, byteArrayOf())
            }
        }

        val offer = pairingOffer(SERVER, transport)
        val qr = offer.qr()
        assertTrue(qr.isNotEmpty())
        qr.fill(0)
        assertEquals(null, offer.pairingCode(transport))
        assertEquals(1, requests)

        val destination = ObsidianStore(directory.resolve("paired.sqlite").toString())
        assertFailsWith<ObsidianException> {
            offer.approvedAccount("correct horse battery".encodeToByteArray(), transport)
        }
        assertFailsWith<ObsidianException.WrongCredential> {
            pairingAccept(offer, transport, destination)
        }
        offer.cancel()
        assertFailsWith<ObsidianException.PairingUsed> { offer.pairingCode(transport) }
        assertFalse(destination.exists())
        assertEquals(1, requests)
    }

    @Test
    fun lockedPairingScanDoesNotCallTheForeignTransport() {
        val store = ObsidianStore(directory.resolve("resume.sqlite").toString())
        val transport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = error("locked scan called transport")
        }

        assertFailsWith<ObsidianException.Locked> {
            store.pairingScan(byteArrayOf(), byteArrayOf(), transport)
        }
    }

    @Test
    fun removingADeviceReportsTypedErrorsWithoutARequest() {
        val transport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = error("a refused removal called transport")
        }
        val store = ObsidianStore(directory.resolve("removal.sqlite").toString())
        val stranger = "00".repeat(16)
        val password = "correct horse battery staple".encodeToByteArray()
        val created = store.createAccount(password, PasswordProfile.CONSTRAINED)
        fun remove() = store.revokeDevice(
            stranger,
            Credential.Account(created.secretKey, password),
            null,
            null,
            null,
            transport,
            null,
        )

        val shown = store.pendingNewRecoveryKey()!!.grouped().encodeToByteArray()
        val another = ObsidianStore(directory.resolve("another.sqlite").toString())
        another.createAccount(password, PasswordProfile.CONSTRAINED)
        val stray = another.pendingNewRecoveryKey()!!.grouped().encodeToByteArray()
        assertFailsWith<ObsidianException.RecoveryKeyMismatch> {
            store.confirmNewRecoveryKit(stray, created.secretKey, password)
        }
        store.confirmNewRecoveryKit(shown, created.secretKey, password)
        assertEquals(null, store.pendingNewRecoveryKey())

        assertEquals(null, store.signInReplaced())
        store.dismissSignInReplaced()
        assertEquals(listOf(true), store.devices().map { it.thisDevice })
        assertEquals(listOf(null to null), store.devices().map { it.name to it.addedOn })
        assertFailsWith<ObsidianException.NotFound> { remove() }
        assertEquals(null, store.unfinishedDeviceRemoval())
        assertEquals(null, store.signInBehind())
        store.dismissSignInBehind()
        store.dismissUnfinishedDeviceRemoval()
        assertEquals(emptyList(), store.unfinishedOrganizationHandovers(transport))
        store.lock()
        assertFailsWith<ObsidianException.Locked> { store.signInReplaced() }
        assertFailsWith<ObsidianException.Locked> { store.devices() }
        assertFailsWith<ObsidianException.Locked> { remove() }
        assertFailsWith<ObsidianException.Locked> { store.unfinishedDeviceRemoval() }
        assertFailsWith<ObsidianException.Locked> { store.signInBehind() }
        assertFailsWith<ObsidianException.Locked> { store.unfinishedOrganizationHandovers(transport) }
    }

    @Test
    fun confirmingAnAccountAsksTheBrowserForAConfirmation() {
        val confirmation = HostedSignIn.forConfirmation()
        assertTrue("act=confirm" in confirmation.browserUrl())
        confirmation.cancel()
        assertFailsWith<ObsidianException.SignInOver> { confirmation.browserUrl() }
        HostedSignIn().use { assertTrue("act=enter" in it.browserUrl()) }
    }

    @Test
    fun createLockAndUnlockWithAKotlinDeviceKey() {
        val key = SoftwareDeviceKey()
        val store = ObsidianStore(directory.resolve("vault.sqlite").toString())
        assertFalse(store.exists())

        store.create(NewProtection.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(1, 1), key.takeCalls())
        val recoveryKey = store.takeNewRecoveryKey()!!
        val grouped = recoveryKey.grouped()
        assertEquals(69, grouped.length)
        assertFalse(recoveryKey.toString().contains(grouped))
        assertEquals(null, store.takeNewRecoveryKey())
        assertTrue(store.recoveryKeyDisplayed())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())

        val work = store.createVault("Work", null)

        store.lock()
        assertTrue(store.isLocked())
        assertFailsWith<ObsidianException.Locked> { store.vaults() }

        assertFailsWith<ObsidianException.DeviceKey> {
            store.unlock(Credential.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        }
        assertTrue(store.isLocked())

        store.unlock(Credential.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(0, 1), key.takeCalls())
        assertFalse(store.needsDeviceEnrolment())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())
        assertTrue(store.vaults().any { it.id == work && it.name == "Work" })

        store.lock()
        store.unlock(Credential.RecoveryKey(grouped.toByteArray()))
        assertEquals(null, store.deviceProtection())
        assertTrue(store.needsDeviceEnrolment())
        store.enrolDevice(DeviceKey.Wrapping(key), null, null)
        assertEquals(Pair(1, 1), key.takeCalls())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())
        assertFalse(store.needsDeviceEnrolment())
        assertFailsWith<ObsidianException.CredentialTooWeak> {
            store.enrolDevice(DeviceKey.Wrapping(SoftwareDeviceKey()), null, null)
        }
        store.lock()
        store.unlock(Credential.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(0, 1), key.takeCalls())
        store.close()
    }

    @Test
    fun deviceUnlockIsRemovedOverTheBinding() {
        val store = ObsidianStore(directory.resolve("removal.sqlite").toString())
        val key = DeviceKey.Wrapping(SoftwareDeviceKey())
        val password = { Credential.Password("correct horse battery".toByteArray()) }
        store.create(
            NewProtection.Password("correct horse battery".toByteArray(), PasswordProfile.CONSTRAINED),
        )
        store.enrolDevice(key, password(), null)
        assertFailsWith<ObsidianException.WrongCredential> {
            store.removeDevice(Credential.Password("wrong horse battery".toByteArray()), null)
        }
        assertTrue(store.unlockMethods().deviceKey)
        store.removeDevice(password(), null)
        assertFalse(store.unlockMethods().deviceKey)
        assertEquals(null, store.deviceProtection())
        store.lock()
        assertFailsWith<ObsidianException> { store.unlock(Credential.Device(key)) }
        store.unlock(password())
        store.close()
    }

    @Test
    fun manualBreachCheckReportsIncompleteResultsAndSkipsRequestsWhileLocked() {
        val store = ObsidianStore(directory.resolve("breach.sqlite").toString())
        val requests = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/range/") { request ->
            requests.incrementAndGet()
            request.sendResponseHeaders(503, -1)
            request.close()
        }
        server.start()
        try {
            store.create(NewProtection.Password("correct horse battery".toByteArray(), PasswordProfile.CONSTRAINED))
            store.saveLogin(
                LoginInput(
                    vaultId = store.vaults().single { it.personal }.id,
                    itemId = null,
                    title = "Synthetic login",
                    username = "",
                    password = "synthetic-breach-fixture".toByteArray(),
                    website = "",
                    note = "",
                ),
            )
            val source = "http://127.0.0.1:${server.address.port}"
            val transport = object : SyncTransport {
                override fun send(request: SyncRequest): SyncResponse =
                    error("an unlinked vault has no account policy to read")
            }
            val plan = store.breachPlan(source, transport)
            assertFailsWith<ObsidianException.NotAllowed> {
                store.runBreachCheck(source, source, plan.generation, transport)
            }
            assertEquals(0, requests.get())
            val approved = store.setBreachConsent(source, source, plan.generation, transport)
            assertEquals(BreachConsentState.ON, approved.consent)
            val result = store.runBreachCheck(source, source, approved.generation, transport)
            assertEquals(BreachOutcome.PARTIAL, result.outcome)
            assertEquals(0u, result.answered)
            assertEquals(1, requests.get())

            store.lock()
            assertFailsWith<ObsidianException.Locked> {
                store.runBreachCheck(source, source, approved.generation, transport)
            }
            assertEquals(1, requests.get())
        } finally {
            server.stop(0)
            store.close()
        }
    }

    @Test
    fun loginsAreSavedListedAndRevealedOverTheBinding() {
        val store = ObsidianStore(directory.resolve("items.sqlite").toString())
        store.create(NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        val personal = store.vaults().first { it.personal }.id

        val id = store.saveLogin(
            LoginInput(
                vaultId = personal,
                itemId = null,
                title = "Example Mail",
                username = "mara@example.com",
                password = "first-password".toByteArray(),
                website = "https://mail.example.com/inbox",
                note = "",
            ),
        )

        val listed = store.items(null).single()
        assertEquals("login", listed.kind)
        assertEquals("Example Mail", listed.title)
        assertEquals("mara@example.com", listed.subtitle)
        assertEquals("mail.example.com", listed.host)
        assertEquals(1, store.items("mail.example").size)
        assertTrue(store.items("no such item").isEmpty())

        val view = store.item(personal, id)
        val password = view.fields.single { it.name == "password" }
        assertTrue(password.concealed)
        assertEquals(null, password.value)
        assertEquals("https://mail.example.com/inbox", view.fields.single { it.name == "url" }.value)
        assertEquals("first-password", String(store.revealField(personal, id, "password")))

        store.saveLogin(
            LoginInput(
                vaultId = personal,
                itemId = id,
                title = "Example Mail",
                username = "mara@example.com",
                password = null,
                website = "https://mail.example.com/inbox",
                note = "",
            ),
        )
        assertEquals("first-password", String(store.revealField(personal, id, "password")))

        store.saveLogin(
            LoginInput(
                vaultId = personal,
                itemId = id,
                title = "Example Mail",
                username = "mara@example.com",
                password = "second-password".toByteArray(),
                website = "https://mail.example.com/inbox",
                note = "",
            ),
        )
        assertEquals("second-password", String(store.revealField(personal, id, "password")))
        assertFailsWith<ObsidianException.InvalidInput> {
            store.saveLogin(
                LoginInput(personal, null, "  ", "mara", "password".toByteArray(), "", ""),
            )
        }
        store.close()
    }

    @Test
    fun previewARestoreThenApplyItWithItsTicket() {
        assertEquals(PasswordStrength.WEAK, passwordStrength("7 chars".toByteArray()))
        assertEquals(PasswordStrength.WEAK, passwordStrength("8 letter".toByteArray()))
        assertEquals(PasswordStrength.FAIR, passwordStrength("Tr0ub4dour&3".toByteArray()))
        assertEquals(PasswordStrength.STRONG, passwordStrength("backup password".toByteArray()))

        val source = ObsidianStore(directory.resolve("source.sqlite").toString())
        source.create(NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        val recoveryKey = source.takeNewRecoveryKey()!!.grouped().toByteArray()
        assertEquals(64, source.recoveryKitId()!!.length)
        source.createVault("Calder Works", null)
        val backup = source.createBackup()
        source.close()

        assertEquals(BackupInfo(recoveryKey = true, password = false), inspectBackup(backup))
        assertFailsWith<ObsidianException.BackupUnopened> {
            inspectBackup(backup.copyOf(backup.size / 2))
        }

        val target = ObsidianStore(directory.resolve("target.sqlite").toString())
        target.create(NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        val own = target.takeNewRecoveryKey()!!.grouped().toByteArray()
        assertFailsWith<ObsidianException.BackupUnopened> { target.previewRestore(backup, own) }
        val preview = target.previewRestore(backup, recoveryKey)
        assertEquals(1u, preview.summary.vaultsCreated)
        assertFalse(preview.addsVaultsToServer)
        assertTrue(preview.summary.items.isEmpty())
        assertEquals(1, target.vaults().size)
        assertFailsWith<ObsidianException.NoPendingRestore> { target.applyRestore("stale", null) }
        assertEquals(preview, target.recountRestore(preview.ticket))

        val offline = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = error("an unlinked restore called transport")
        }
        assertEquals(preview.summary, target.applyRestore(preview.ticket, offline))
        assertTrue(target.vaults().any { it.name == "Calder Works" })
        val again = target.previewRestore(backup, recoveryKey)
        target.cancelRestore()
        assertFailsWith<ObsidianException.NoPendingRestore> { target.applyRestore(again.ticket, null) }
        target.close()
    }
}
