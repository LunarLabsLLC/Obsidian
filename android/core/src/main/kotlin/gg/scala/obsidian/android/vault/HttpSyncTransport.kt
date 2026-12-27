package gg.scala.obsidian.android.vault

import gg.scala.obsidian.ffi.SyncMethod
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncResponse
import gg.scala.obsidian.ffi.SyncTransport
import gg.scala.obsidian.ffi.SyncTransportException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.URI
import java.net.URISyntaxException
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.TimeUnit.NANOSECONDS
import java.util.concurrent.TimeoutException
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.BufferedSink

/**
 * @author Luna
 * @date 2026-12-18
 */
class HttpSyncTransport(
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val maxResponseBytes: Int = DEFAULT_MAX_RESPONSE_BYTES,
    private val requestTimeoutMs: Int = DEFAULT_REQUEST_TIMEOUT_MS,
    dnsLookup: ((String) -> List<InetAddress>)? = null,
) : SyncTransport {
    private val inFlight = Semaphore(MAX_IN_FLIGHT_REQUESTS)

    private val client by lazy {
        require(requestTimeoutMs > 0)
        OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectTimeout(connectTimeoutMs.toLong(), MILLISECONDS)
            .readTimeout(readTimeoutMs.toLong(), MILLISECONDS)
            .writeTimeout(0, MILLISECONDS)
            .callTimeout(requestTimeoutMs.toLong(), MILLISECONDS)
            .apply { dnsLookup?.let { dns(Dns(it)) } }
            .build()
    }

    override fun send(request: SyncRequest): SyncResponse {
        val deadlineNanos = System.nanoTime() + MILLISECONDS.toNanos(requestTimeoutMs.toLong())
        try {
            val mediaType = if (request.json) JSON_MEDIA_TYPE else CBOR_MEDIA_TYPE
            val httpRequest = Request.Builder()
                .url(validateUrl(request.url))
                .header("Accept", mediaType)
            request.proof?.let { proof ->
                httpRequest.header(PROOF_HEADER, proof)
            }
            request.mailboxReadSecret?.let { secret ->
                httpRequest.header("Authorization", "Bearer ${base64Url(secret)}")
            }
            request.ticket?.let { ticket ->
                httpRequest.header(TICKET_HEADER, base64Url(ticket))
            }
            when (request.method) {
                SyncMethod.GET -> httpRequest.get()
                SyncMethod.DELETE -> httpRequest.delete(RequestBody.EMPTY.asOneShot())
                SyncMethod.POST -> httpRequest.post(request.body.toRequestBody(mediaType.toMediaType()).asOneShot())
                SyncMethod.PUT -> httpRequest.put(request.body.toRequestBody(mediaType.toMediaType()).asOneShot())
            }
            return awaitResponse(client.newCall(httpRequest.build()), deadlineNanos)
        } catch (error: SyncTransportException) {
            throw error
        } catch (_: IOException) {
            throw SyncTransportException.Failed()
        } catch (_: SecurityException) {
            throw SyncTransportException.Failed()
        } catch (_: IllegalArgumentException) {
            throw SyncTransportException.Failed()
        }
    }

    private fun awaitResponse(call: Call, deadlineNanos: Long): SyncResponse {
        if (deadlineNanos - System.nanoTime() <= 0 || !inFlight.tryAcquire()) {
            throw SyncTransportException.Failed()
        }
        val responseResult = CompletableFuture<Result<SyncResponse>>()
        responseResult.whenComplete { _, _ -> inFlight.release() }
        try {
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    responseResult.complete(Result.failure(e))
                }

                override fun onResponse(call: Call, response: Response) {
                    val result = runCatching {
                        response.use {
                            val status = it.code
                            if (status !in 100..599 || status in 300..399) {
                                throw SyncTransportException.Failed()
                            }
                            SyncResponse(status = status.toUShort(), body = readBounded(it.body.byteStream()))
                        }
                    }
                    responseResult.complete(result)
                }
            })
        } catch (error: RuntimeException) {
            responseResult.complete(Result.failure(error))
            throw error
        }
        val result = try {
            responseResult.get(deadlineNanos - System.nanoTime(), NANOSECONDS)
        } catch (_: TimeoutException) {
            call.cancel()
            throw SyncTransportException.Failed()
        } catch (_: InterruptedException) {
            call.cancel()
            Thread.currentThread().interrupt()
            throw SyncTransportException.Failed()
        }
        return result.getOrThrow()
    }

    private fun RequestBody.asOneShot(): RequestBody {
        val body = this
        return object : RequestBody() {
            override fun contentType() = body.contentType()
            override fun contentLength() = body.contentLength()
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) = body.writeTo(sink)
        }
    }

    private fun validateUrl(raw: String): String {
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
        return raw
    }

    private fun readBounded(stream: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) {
                break
            }
            if (read > maxResponseBytes - total) {
                throw SyncTransportException.Failed()
            }
            total += read
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    companion object {
        private const val MAX_IN_FLIGHT_REQUESTS = 5
        const val PROOF_HEADER = "obsidian-proof"
        const val TICKET_HEADER = "obsidian-ticket"
        const val CBOR_MEDIA_TYPE = "application/cbor"
        const val JSON_MEDIA_TYPE = "application/json"
        const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        const val DEFAULT_READ_TIMEOUT_MS = 30_000
        const val DEFAULT_REQUEST_TIMEOUT_MS = 30_000
        const val DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

        private fun base64Url(secret: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(secret)

        private fun isLoopbackHost(host: String): Boolean =
            host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
    }
}
