package gg.scala.obsidian.android.vault

import androidx.lifecycle.viewModelScope
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.SyncMethod
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-20
 */
@RunWith(AndroidJUnit4::class)
class LiveMaintenanceTest {
    @Test
    fun verifiedPullAndExplicitRetryAgainstLiveServer() = runBlocking<Unit> {
        val args = InstrumentationRegistry.getArguments()
        val controlId = args.getString("obsidianMaintenanceControl").orEmpty()
        assumeTrue("Run with scripts/android/live-maintenance.sh", controlId.isNotEmpty())
        require(controlId.matches(Regex("[A-Za-z0-9]{8}")))
        val server = requireNotNull(args.getString("obsidianTestServer"))
        require(server.matches(Regex("https://127[.]0[.]0[.]1:[1-9][0-9]{0,4}")))
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val directory = File(cache, "obsidian-maintenance-$controlId")
        check(directory.mkdir())

        val https = HttpSyncTransport()
        val beforeCommit = AtomicReference<(() -> Unit)?>(null)
        val hookFailure = AtomicReference<Throwable?>(null)
        val commitStatuses = ConcurrentLinkedQueue<UShort>()
        val transport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse {
                if (request.method != SyncMethod.POST || !request.url.endsWith("/commits")) {
                    return https.send(request)
                }
                try {
                    beforeCommit.getAndSet(null)?.invoke()
                } catch (failure: Exception) {
                    hookFailure.set(failure)
                    throw SyncTransportException.Failed()
                }
                return https.send(request).also { commitStatuses.add(it.status) }
            }
        }
        val password = "Synthetic integration test password 718".toByteArray()
        try {
            val localPath = File(directory, "local.sqlite").path
            val localAlias = "gg.scala.obsidian.maintenance.$controlId.local"
            val peer = VaultSession(File(directory, "peer.sqlite").path, "gg.scala.obsidian.maintenance.$controlId.peer")
            val banner = SyncNowOutcome.Maintenance("Synthetic maintenance acceptance")
            val queuedTitle = "Queued login"
            val revisedTitle = "Queued login revised"
            var localSecret = ByteArray(0)
            try {
                val local = VaultSession(localPath, localAlias, transport = transport)
                val created = local.createAccount(password)
                localSecret = created.secretKey
                val queuedId = local.withModel(localSecret) { model ->
                    val recoveryKey: String
                    run {
                        recoveryKey = local.pendingRecoveryKey()
                        assertTrue(recoveryKey.isNotEmpty())
                        local.confirmRecoveryKey()
                        local.signUpServer(server, null, created.secretKey, password)
                        val seedId = local.saveLogin(
                            LoginInput(local.personalVault(), null, "Seed login", "", null, "", ""),
                        )
                        local.lock()
                        assertEquals(SyncNowOutcome.Synced, model.openWithPassword(password).syncOutcome)
                        peer.signInServer(server, created.accountId, created.secretKey, password)
                        assertEquals(seedId, peer.items("Seed login").single().itemId)
                    }

                    val remoteTitle = "Peer login"
                    val remoteId = peer.saveLogin(LoginInput(peer.personalVault(), null, remoteTitle, "", null, "", ""))
                    withContext(Dispatchers.Main) {
                        model.newLogin()
                        model.draft { it.copy(title = queuedTitle) }
                        model.saveDraft()
                    }
                    val queuedState = model.awaitIdle(Route.LIST)
                    val queuedId = queuedState.items.single { it.title == queuedTitle }.itemId
                    assertTrue(queuedState.items.none { it.itemId == remoteId })

                    val beforeRefusal = commitStatuses.toList()
                    beforeCommit.set {
                        check(peer.syncNow() == SyncNowOutcome.Synced) { "Could not publish the peer login" }
                        runBlocking { control(directory, "on") }
                    }
                    val duringMaintenance = model.retrySync()
                    hookFailure.get()?.let { throw AssertionError("Could not prepare the maintenance race", it) }
                    assertEquals(beforeRefusal + 503.toUShort(), commitStatuses.toList())
                    assertEquals(banner, duringMaintenance.syncOutcome)
                    assertTrue(duringMaintenance.maintenanceEntry != null)
                    assertEquals(remoteTitle, duringMaintenance.items.single { it.itemId == remoteId }.title)
                    assertEquals(queuedTitle, duringMaintenance.items.single { it.itemId == queuedId }.title)

                    withContext(Dispatchers.Main) {
                        model.editDetail()
                        model.draft { it.copy(title = revisedTitle) }
                        model.saveDraft()
                    }
                    val revisedState = model.awaitIdle(Route.LIST)
                    assertEquals(revisedTitle, revisedState.items.single { it.itemId == queuedId }.title)
                    assertEquals(banner, peer.syncNow())
                    assertTrue(peer.items(null).none { it.itemId == queuedId })
                    queuedId
                }

                val afterRefusal = commitStatuses.toList()
                VaultSession(localPath, localAlias, transport = transport).withModel(localSecret) { reopened ->
                    val reopenedState = reopened.openWithPassword(password)
                    assertEquals(banner, reopenedState.syncOutcome)
                    assertEquals(revisedTitle, reopenedState.items.single { it.itemId == queuedId }.title)
                    assertEquals(afterRefusal, commitStatuses.toList())

                    control(directory, "off")
                    assertEquals(SyncNowOutcome.Synced, peer.syncNow())
                    assertTrue(peer.items(null).none { it.itemId == queuedId })
                    val retried = reopened.retrySync()
                    assertEquals(SyncNowOutcome.Synced, retried.syncOutcome)
                    assertNull(retried.maintenanceEntry)
                    assertEquals(SyncNowOutcome.Synced, peer.syncNow())
                    assertEquals(queuedId, peer.items(revisedTitle).single().itemId)
                }
            } finally {
                localSecret.fill(0)
                peer.close()
            }
        } finally {
            password.fill(0)
            directory.deleteRecursively()
        }
    }

    private suspend fun VaultViewModel.openWithPassword(password: ByteArray): VaultUiState {
        withContext(Dispatchers.Main) { start() }
        awaitIdle(Route.UNLOCK)
        withContext(Dispatchers.Main) {
            password(password.decodeToString())
            unlockWithPassword()
        }
        return awaitIdle(Route.LIST)
    }

    private suspend fun VaultViewModel.retrySync(): VaultUiState {
        withContext(Dispatchers.Main) { syncNow() }
        return awaitIdle(Route.LIST)
    }

    private suspend fun VaultViewModel.awaitIdle(route: Route): VaultUiState = withTimeout(45_000) {
        ui.first { !it.busy && !it.syncing && ((it.route == route && (route != Route.LIST || it.syncOutcome != null)) || it.error != null) }.also {
            check(it.error == null) { it.error.orEmpty() }
        }
    }

    private suspend fun <T> VaultSession.withModel(secret: ByteArray, block: suspend (VaultViewModel) -> T): T {
        val session = this
        val accountVault = object : Vault by session {
            override fun unlockWithPassword(password: ByteArray) = session.unlockWithAccount(secret, password)
        }
        val model = VaultViewModel(accountVault, biometricsReady = { false }, copyToClipboard = { _, _ -> })
        try {
            return block(model)
        } finally {
            withContext(Dispatchers.Main) {
                model.viewModelScope.cancel()
                model.onCleared()
            }
        }
    }

    private suspend fun control(directory: File, action: String) {
        check(File(directory, "$action.request").createNewFile())
        val acknowledgment = File(directory, "$action.done")
        withTimeout(25_000) {
            while (!acknowledgment.isFile) delay(100)
        }
    }
}
