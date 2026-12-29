package gg.scala.obsidian.android.ui.screen.devices

import gg.scala.obsidian.ffi.DeviceView

/**
 * @author Luna
 * @date 2026-12-28
 */
class DevicesActions(
    val open: () -> Unit = {},
    val leave: () -> Unit = {},
    val recogniseDevice: () -> Unit = {},
    val askToRemove: (DeviceView) -> Unit = {},
    val remove: () -> Unit = {},
    val endWarning: () -> Unit = {},
    val replaceRecoveryKey: () -> Unit = {},
    val showNewKit: () -> Unit = {},
    val saveKit: () -> Unit = {},
    val checkKit: () -> Unit = {},
    val lastFour: (String) -> Unit = {},
    val confirmKit: () -> Unit = {},
)
