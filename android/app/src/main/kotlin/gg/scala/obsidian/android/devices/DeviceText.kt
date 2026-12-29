package gg.scala.obsidian.android.devices

import gg.scala.obsidian.ffi.DeviceJoin
import gg.scala.obsidian.ffi.DeviceView
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale

private val added: DateTimeFormatter = DateTimeFormatter.ofPattern("MMM d, yyyy", Locale.US)

internal const val KIT_FILE_NAME = "obsidian-recovery-kit.txt"

internal val DeviceView.shownName: String
    get() = name ?: "Unnamed device"

internal val DeviceView.addedOnText: String?
    get() = addedOn?.let { "Added ${LocalDate.parse(it).format(added)}" }

internal val DeviceView.idText: String
    get() = "ID ${deviceId.take(8).chunked(4).joinToString(" ")}"

internal fun DevicesState.details(device: DeviceView): List<String> {
    val id = device.idText.takeIf { showsId(device) }
    val recovered = "Added by Recovery Key".takeIf { device.joinedBy == DeviceJoin.RECOVERY }
    return if (device.name == null) {
        listOfNotNull("This device".takeIf { device.thisDevice }, id, device.addedOnText ?: recovered)
    } else {
        listOfNotNull("This device".takeIf { device.thisDevice }, device.addedOnText, id)
    }
}

internal fun DevicesState.kitText(recoveryKey: String): String =
    "Obsidian recovery kit\n\nAccount ID     $accountId\nServer         $server\n" +
        "Recovery Key   $recoveryKey\n\nThe Recovery Key alone opens this vault.\n"
