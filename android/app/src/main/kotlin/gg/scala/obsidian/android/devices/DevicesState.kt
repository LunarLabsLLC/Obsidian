package gg.scala.obsidian.android.devices

import gg.scala.obsidian.ffi.DeviceView
import gg.scala.obsidian.ffi.SignInReplaced

enum class DevicesStep {
    LIST,
    REMOVE,
    KIT,
    CHECK_KIT,
    KEY_REPLACED,
    ALREADY_REMOVED,
    NOT_REMOVED,
    REMOVED_WITH_OLD_PASSWORD,
}

/**
 * @author Luna
 * @date 2026-12-28
 */
data class DevicesState(
    val step: DevicesStep = DevicesStep.LIST,
    val devices: List<DeviceView> = emptyList(),
    val server: String = "",
    val accountId: String = "",
    val unfinished: String? = null,
    val kitPending: Boolean = false,
    val signInReplaced: SignInReplaced? = null,
    val keyReplaced: Boolean = false,
    val target: DeviceView? = null,
    val recoveryKey: String = "",
    val lastFour: String = "",
) {
    val active: List<DeviceView>
        get() = devices.filter { it.removedAtEntry == null }.sortedByDescending { it.addedAtEntry }

    val knowsThisDevice: Boolean
        get() = active.any { it.thisDevice }

    val namesUnclear: Boolean
        get() = active.size > 1 && active.any(::unclear)

    fun showsId(device: DeviceView): Boolean = unclear(device) || (device.thisDevice && namesUnclear)

    private fun unclear(device: DeviceView): Boolean =
        device.name == null || active.any { it.deviceId != device.deviceId && it.name == device.name }

    fun back(): DevicesState? = when (step) {
        DevicesStep.LIST -> null
        DevicesStep.CHECK_KIT -> copy(step = DevicesStep.KIT, lastFour = "")
        else -> copy(
            step = DevicesStep.LIST,
            target = null,
            recoveryKey = "",
            lastFour = "",
            keyReplaced = keyReplaced && step != DevicesStep.KEY_REPLACED,
        )
    }

    fun refreshed(from: DevicesState): DevicesState = from.copy(
        step = step,
        keyReplaced = keyReplaced,
        target = target,
        recoveryKey = recoveryKey,
        lastFour = lastFour,
    )
}
