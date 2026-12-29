package gg.scala.obsidian.android.devices

import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket

/**
 * @author Luna
 * @date 2026-12-28
 */
class RelayTransport(private val port: Int) : SyncTransport {
    override fun send(request: SyncRequest): SyncResponse {
        val (status, body) = exchange(request.method.name, request.url, request.proof, request.body)
        if (status == 0) throw SyncTransportException.Failed()
        return SyncResponse(status.toUShort(), body)
    }

    fun command(command: String): ByteArray = exchange("COMMAND", command, null, ByteArray(0)).second

    private fun exchange(method: String, target: String, proof: String?, body: ByteArray): Pair<Int, ByteArray> =
        Socket("127.0.0.1", port).use { socket ->
            DataOutputStream(socket.getOutputStream().buffered()).run {
                for (field in listOf(method.toByteArray(), target.toByteArray(), proof?.toByteArray(), body)) {
                    writeInt(field?.size ?: -1)
                    field?.let(::write)
                }
                flush()
            }
            DataInputStream(socket.getInputStream().buffered()).run {
                readUnsignedShort() to ByteArray(readInt()).also(::readFully)
            }
        }
}
