package gg.scala.obsidian.android.vault

import gg.scala.obsidian.ffi.SyncMethod
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URISyntaxException
import java.net.URL
import java.util.Base64
import javax.net.ssl.HttpsURLConnection

/**
 * @author Luna
 * @date 2026-12-18
 */
class HttpSyncTransport(
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val maxResponseBytes: Int = DEFAULT_MAX_RESPONSE_BYTES,
) : SyncTransport {
    override fun send(request: SyncRequest): SyncResponse {
        val url = validateUrl(request.url)
        val connection = openConnection(url)
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = connectTimeoutMs
            connection.readTimeout = readTimeoutMs
            connection.setRequestProperty("Accept", CBOR_MEDIA_TYPE)
            request.proof?.let { proof ->
                connection.setRequestProperty(PROOF_HEADER, proof)
            }
            request.mailboxReadSecret?.let { secret ->
                val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(secret)
                connection.setRequestProperty("Authorization", "Bearer $encoded")
            }
            when (request.method) {
                SyncMethod.GET -> {
                    connection.requestMethod = "GET"
                }
                SyncMethod.DELETE -> {
                    connection.requestMethod = "DELETE"
                }
                SyncMethod.POST -> {
                    connection.requestMethod = "POST"
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", CBOR_MEDIA_TYPE)
                    connection.setFixedLengthStreamingMode(request.body.size)
                    connection.outputStream.use { output ->
                        output.write(request.body)
                    }
                }
            }
            val status = connection.responseCode
            if (status !in 100..599 || status in 300..399) {
                throw SyncTransportException.Failed()
            }
            val stream = if (status < 400) connection.inputStream else connection.errorStream
            val body = readBounded(stream)
            return SyncResponse(status = status.toUShort(), body = body)
        } catch (error: SyncTransportException) {
            throw error
        } catch (_: IOException) {
            throw SyncTransportException.Failed()
        } catch (_: SecurityException) {
            throw SyncTransportException.Failed()
        } catch (_: IllegalArgumentException) {
            throw SyncTransportException.Failed()
        } finally {
            connection.disconnect()
        }
    }

    private fun validateUrl(raw: String): URL {
        val uri = try {
            URI(raw)
        } catch (_: URISyntaxException) {
            throw SyncTransportException.Failed()
        }
        val scheme = uri.scheme?.lowercase() ?: throw SyncTransportException.Failed()
        val host = uri.host?.lowercase() ?: throw SyncTransportException.Failed()
        if (uri.userInfo != null || uri.fragment != null) {
            throw SyncTransportException.Failed()
        }
        val allowed = when (scheme) {
            "https" -> true
            "http" -> allowLoopbackHttp && isLoopbackHost(host)
            else -> false
        }
        if (!allowed) {
            throw SyncTransportException.Failed()
        }
        return try {
            uri.toURL()
        } catch (_: IllegalArgumentException) {
            throw SyncTransportException.Failed()
        } catch (_: IOException) {
            throw SyncTransportException.Failed()
        }
    }

    private fun openConnection(url: URL): HttpURLConnection {
        val connection = try {
            url.openConnection()
        } catch (_: IOException) {
            throw SyncTransportException.Failed()
        }
        if (url.protocol.equals("https", ignoreCase = true) && connection !is HttpsURLConnection) {
            throw SyncTransportException.Failed()
        }
        return connection as? HttpURLConnection ?: throw SyncTransportException.Failed()
    }

    private fun readBounded(stream: InputStream?): ByteArray {
        if (stream == null) {
            return ByteArray(0)
        }
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        stream.use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) {
                    break
                }
                total += read
                if (total > maxResponseBytes) {
                    throw SyncTransportException.Failed()
                }
                output.write(buffer, 0, read)
            }
        }
        return output.toByteArray()
    }

    companion object {
        const val PROOF_HEADER = "obsidian-proof"
        const val CBOR_MEDIA_TYPE = "application/cbor"
        const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        const val DEFAULT_READ_TIMEOUT_MS = 30_000
        const val DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

        private fun isLoopbackHost(host: String): Boolean =
            host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
    }
}
