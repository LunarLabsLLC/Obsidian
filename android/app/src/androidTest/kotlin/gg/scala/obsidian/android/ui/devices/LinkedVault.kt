package gg.scala.obsidian.android.ui.devices

import gg.scala.obsidian.android.vault.Vault
import gg.scala.obsidian.ffi.DeviceJoin
import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncStatus
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * @author Luna
 * @date 2026-12-28
 */
class LinkedVault(private val local: Vault) : Vault by local {
    @Volatile var registry = listOf(laptop, phone)
    @Volatile var pending = ""
    @Volatile var unfinished: String? = null
    @Volatile var refusal: ObsidianException? = null
    @Volatile var held: CountDownLatch? = null

    override fun syncStatus(): SyncStatus = local.syncStatus().copy(serverUrl = SERVER, registered = true)

    override fun syncNow(): SyncNowOutcome = SyncNowOutcome.Synced

    override fun devices(): List<DeviceView> = opened { registry }

    override fun unfinishedDeviceRemoval(): String? = opened { unfinished }

    override fun recoveryKeyChangeUnfinished(): Boolean = opened { unfinished != null }

    override fun pendingRecoveryKey(): String = opened { pending }

    override fun removeDevice(deviceId: String, password: ByteArray): String {
        held?.await(HELD_SECONDS, TimeUnit.SECONDS)
        val refused = refusal ?: ObsidianException.Locked().takeIf { local.isLocked() }
        if (refused is ObsidianException.SyncTransport || refused is ObsidianException.Locked) unfinished = deviceId
        if (refused != null) throw refused
        unfinished = null
        registry = registry.map { if (it.deviceId == deviceId) it.copy(removedAtEntry = 9u) else it }
        pending = NEW_KEY
        return pending
    }

    override fun checkedNewRecoveryKey(): String =
        opened { pending }.ifEmpty { throw ObsidianException.NoPendingRecoveryKey() }

    override fun confirmNewRecoveryKey(password: ByteArray) = opened {
        refusal?.let { throw it }
        pending = ""
    }

    private fun <T> opened(read: () -> T): T {
        if (local.isLocked()) throw ObsidianException.Locked()
        return read()
    }

    companion object {
        const val SERVER = "https://vault.example.com"
        val NEW_KEY = "AAAA-".repeat(13) + "8V6N"
        private const val HELD_SECONDS = 30L
        val phone = DeviceView("c41e90a7", true, DeviceJoin.PAIRING, 3u, null, "Sample phone", "2026-12-27")
        val laptop = DeviceView("7b02d3f8", false, DeviceJoin.PAIRING, 1u, null, "Sample laptop", "2026-12-14")
    }
}
