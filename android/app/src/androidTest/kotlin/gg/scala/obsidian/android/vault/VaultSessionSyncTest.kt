package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.AnchorPoint
import gg.scala.obsidian.ffi.FreshnessAnchor
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.PasswordProfile
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import kotlin.io.path.createTempDirectory

/**
 * @author Luna
 * @date 2026-12-18
 */
@RunWith(AndroidJUnit4::class)
class VaultSessionSyncTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val file = File(context.filesDir, "sync-session-test.sqlite")
    private var nextTransportResult: (() -> SyncResponse)? = null
    private var observedUrl: String? = null
    private lateinit var session: VaultSession

    private val stubTransport = object : SyncTransport {
        override fun send(request: SyncRequest): SyncResponse {
            observedUrl = request.url
            val handler = nextTransportResult ?: throw SyncTransportException.Failed()
            return handler()
        }
    }

    @Before
    fun freshVault() {
        file.delete()
        File("${file.path}-wal").delete()
        File("${file.path}-shm").delete()
        nextTransportResult = null
        observedUrl = null
        session = VaultSession(
            path = file.path,
            keyAlias = "gg.scala.obsidian.sync.test",
            transport = stubTransport,
        )
    }

    @After
    fun closeVault() {
        session.close()
        file.delete()
    }

    @Test
    fun theOnlyDeviceTakesTheSystemNameAndCannotBeRemovedWithoutAServer() {
        val password = "correct horse battery staple 42"
        session.useDeviceName("Sample phone", 0)
        session.create(password.toByteArray())
        session.confirmRecoveryKey()
        val device = session.devices().single()
        assertTrue(device.thisDevice)
        assertNull(device.removedAtEntry)
        assertNull(session.unfinishedDeviceRemoval())
        assertThrows(ObsidianException::class.java) { session.removeDevice(device.deviceId, password.toByteArray()) }
        assertEquals(device.deviceId, session.devices().single().deviceId)
        assertEquals("", session.pendingRecoveryKey())
        session.lock()
        assertThrows(ObsidianException.Locked::class.java) { session.devices() }
    }

    @Test
    fun newVaultSyncStatusIsUnlinked() {
        session.create("correct horse battery staple 42".toByteArray())
        session.confirmRecoveryKey()
        val status = session.syncStatus()
        assertEquals(32, status.accountId.length)
        assertNull(status.serverUrl)
        assertFalse(status.registered)
        assertEquals(1, status.vaults.size)
    }

    @Test
    fun serverInfoRejectsInsecureNonLoopbackUrl() {
        assertThrows(ObsidianException.InvalidInput::class.java) {
            session.serverInfo("http://vault.example.com")
        }
    }

    @Test
    fun serverInfoSurfacesHttpErrorAndTransportFailure() {
        nextTransportResult = { SyncResponse(503.toUShort(), ByteArray(0)) }
        val error = assertThrows(ObsidianException.SyncHttp::class.java) {
            session.serverInfo("https://vault.example.com")
        }
        assertEquals(503.toUShort(), error.status)
        assertEquals("https://vault.example.com/v1/info", observedUrl)

        nextTransportResult = { throw SyncTransportException.Failed() }
        assertThrows(ObsidianException.SyncTransport::class.java) {
            session.serverInfo("https://vault.example.com")
        }
    }

    @Test
    fun createAccountUnlockWithSecretKeyAndValidateServerAuth() {
        val password = "correct horse battery staple 42".toByteArray()
        val created = session.createAccount(password)
        assertEquals(32, created.accountId.length)
        assertEquals(created.accountId, session.accountId())
        session.confirmRecoveryKey()

        session.lock()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.unlockWithAccount(created.secretKey, "wrong password".toByteArray())
        }
        session.unlockWithAccount(created.secretKey, password)
        assertFalse(session.isLocked())

        assertThrows(ObsidianException.InvalidInput::class.java) {
            session.signUpServer("http://vault.example.com", null, created.secretKey, password)
        }
        assertThrows(ObsidianException.SyncTransport::class.java) {
            session.signUpServer("https://vault.example.com", "user@example.com", created.secretKey, password)
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.accountDeletionStatus()
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.scheduleAccountDeletion(created.secretKey, password)
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.cancelAccountDeletion()
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.recoveryClaims()
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.cancelRecovery("ab".repeat(16))
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.emergencyRequests()
        }
        assertThrows(ObsidianException.NotAllowed::class.java) {
            session.denyEmergencyRequest("ab".repeat(16))
        }
    }

    @Test
    fun accountSignsUpAndSyncsAcrossTwoSessionsAgainstLiveServer() {
        val server = InstrumentationRegistry.getArguments().getString("obsidianTestServer").orEmpty()
        assumeTrue("Set obsidianTestServer to a disposable HTTPS Obsidian instance", server.isNotBlank())
        require(server.startsWith("https://"))

        val directory = createTempDirectory(context.cacheDir.toPath(), "obsidian-live-sync-").toFile()
        val password = "Synthetic integration test password 718".toByteArray()
        try {
            val creator = VaultSession(File(directory, "creator.sqlite").path, "gg.scala.obsidian.sync.live.creator")
            try {
                val created = creator.createAccount(password)
                try {
                    creator.confirmRecoveryKey()
                    creator.signUpServer(server, null, created.secretKey, password)
                    val itemId = creator.saveLogin(
                        LoginInput(creator.personalVault(), null, "Live sync fixture", "fixture", null, "", ""),
                    )
                    creator.syncNow()

                    val peerPath = File(directory, "peer.sqlite").path
                    val peerAlias = "gg.scala.obsidian.sync.live.peer"
                    val peer = VaultSession(peerPath, peerAlias)
                    val secondTitle = "Created after peer bootstrap"
                    val secondItemId = try {
                        peer.signInServer(server, created.accountId, created.secretKey, password)
                        assertEquals(created.accountId, peer.accountId())
                        assertEquals(itemId, peer.items("Live sync fixture").single().itemId)

                        val newItemId = creator.saveLogin(
                            LoginInput(creator.personalVault(), null, secondTitle, "fixture", null, "", ""),
                        )
                        creator.syncNow()
                        assertTrue(peer.items(secondTitle).isEmpty())
                        peer.syncNow()
                        assertEquals(newItemId, peer.items(secondTitle).single().itemId)
                        newItemId
                    } finally {
                        peer.close()
                    }

                    val reopened = VaultSession(peerPath, peerAlias)
                    try {
                        reopened.unlockWithAccount(created.secretKey, password)
                        assertEquals(secondItemId, reopened.items(secondTitle).single().itemId)
                    } finally {
                        reopened.close()
                    }

                    val collisionDirectory = createTempDirectory(directory.toPath(), "collision-").toFile()
                    assertPublicationPreservesExistingDestination(collisionDirectory, server, created, password)
                } finally {
                    created.secretKey.fill(0)
                }
            } finally {
                creator.close()
            }
        } finally {
            password.fill(0)
            directory.deleteRecursively()
        }
    }

    private fun assertPublicationPreservesExistingDestination(
        directory: File,
        server: String,
        created: AccountCreated,
        password: ByteArray,
    ) {
        val destination = File(directory, "vault.sqlite")
        val original = "Existing vault fixture"
        val joining = ObsidianStore(destination.path)
        try {
            joining.bindAnchor(object : FreshnessAnchor {
                override fun anchorRead(store: String): AnchorPoint? = null

                override fun anchorWrite(store: String, generation: ULong, digest: ByteArray) {
                    check(File(directory, ".obsidian-pairing-$store").isFile)
                    check(destination.createNewFile())
                    destination.writeText(original)
                }
            })
            assertThrows(ObsidianException.AlreadyExists::class.java) {
                joining.signInServer(
                    server,
                    created.accountId,
                    created.secretKey,
                    password,
                    PasswordProfile.STANDARD,
                    HttpSyncTransport(),
                )
            }
            assertEquals(original, destination.readText())
            assertEquals(setOf(destination.name), checkNotNull(directory.list()).toSet())
        } finally {
            joining.close()
        }
    }
}
