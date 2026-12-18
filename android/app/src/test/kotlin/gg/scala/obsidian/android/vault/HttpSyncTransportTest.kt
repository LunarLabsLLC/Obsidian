package gg.scala.obsidian.android.vault

import com.sun.net.httpserver.HttpServer
import gg.scala.obsidian.ffi.SyncMethod
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncTransportException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.InetSocketAddress
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * @author Luna
 * @date 2026-12-18
 */
class HttpSyncTransportTest {
    @Test
    fun getAndPostForwardHeadersAndCborBody() {
        val observedProof = AtomicReference<String>()
        val observedAuth = AtomicReference<String>()
        val observedContentType = AtomicReference<String>()
        val observedBody = AtomicReference<ByteArray>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/mailbox") { exchange ->
            observedProof.set(exchange.requestHeaders.getFirst(HttpSyncTransport.PROOF_HEADER))
            observedAuth.set(exchange.requestHeaders.getFirst("Authorization"))
            observedContentType.set(exchange.requestHeaders.getFirst("Content-Type"))
            observedBody.set(exchange.requestBody.readBytes())
            val reply = byteArrayOf(0xa1.toByte(), 0x61, 0x76, 0x01)
            exchange.sendResponseHeaders(200, reply.size.toLong())
            exchange.responseBody.use { it.write(reply) }
        }
        server.start()
        try {
            val port = server.address.port
            val secret = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
            val payload = byteArrayOf(0x0a, 0x0b, 0x0c)
            val transport = HttpSyncTransport(allowLoopbackHttp = true)
            val response = transport.send(
                SyncRequest(
                    method = SyncMethod.POST,
                    url = "http://127.0.0.1:$port/v1/mailbox",
                    body = payload,
                    proof = "proof-token",
                    mailboxReadSecret = secret,
                ),
            )
            assertEquals(200.toUShort(), response.status)
            assertArrayEquals(byteArrayOf(0xa1.toByte(), 0x61, 0x76, 0x01), response.body)
            assertEquals("proof-token", observedProof.get())
            assertEquals(
                "Bearer ${Base64.getUrlEncoder().withoutPadding().encodeToString(secret)}",
                observedAuth.get(),
            )
            assertEquals(HttpSyncTransport.CBOR_MEDIA_TYPE, observedContentType.get())
            assertArrayEquals(payload, observedBody.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun redirectsAreRefusedWithoutFollowingTarget() {
        val targetReached = AtomicBoolean(false)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/start") { exchange ->
            val port = server.address.port
            exchange.responseHeaders.add("Location", "http://127.0.0.1:$port/target")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/target") { exchange ->
            targetReached.set(true)
            exchange.sendResponseHeaders(200, 0)
            exchange.close()
        }
        server.start()
        try {
            val port = server.address.port
            val transport = HttpSyncTransport(allowLoopbackHttp = true)
            assertThrows(SyncTransportException.Failed::class.java) {
                transport.send(
                    SyncRequest(
                        method = SyncMethod.GET,
                        url = "http://127.0.0.1:$port/start",
                        body = ByteArray(0),
                        proof = null,
                        mailboxReadSecret = null,
                    ),
                )
            }
            assertFalse(targetReached.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun nonHttpsAndNonLoopbackHttpAreRefused() {
        val strict = HttpSyncTransport()
        val testTransport = HttpSyncTransport(allowLoopbackHttp = true)
        for (url in listOf("http://127.0.0.1:8080/v1/info", "http://example.com/v1/info", "file:///etc/hosts")) {
            assertThrows(SyncTransportException.Failed::class.java) {
                strict.send(
                    SyncRequest(
                        method = SyncMethod.GET,
                        url = url,
                        body = ByteArray(0),
                        proof = null,
                        mailboxReadSecret = null,
                    ),
                )
            }
        }
        assertThrows(SyncTransportException.Failed::class.java) {
            testTransport.send(
                SyncRequest(
                    method = SyncMethod.GET,
                    url = "http://example.com/v1/info",
                    body = ByteArray(0),
                    proof = null,
                    mailboxReadSecret = null,
                ),
            )
        }
    }

    @Test
    fun errorBodiesReturnStatusAndOversizedRepliesAreRefused() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/err") { exchange ->
            val body = byteArrayOf(0x63, 0x62, 0x61, 0x64)
            exchange.sendResponseHeaders(409, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        server.createContext("/big") { exchange ->
            val body = ByteArray(1024) { 0x42 }
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            val port = server.address.port
            val transport = HttpSyncTransport(allowLoopbackHttp = true, maxResponseBytes = 256)
            val errResponse = transport.send(
                SyncRequest(
                    method = SyncMethod.GET,
                    url = "http://127.0.0.1:$port/err",
                    body = ByteArray(0),
                    proof = null,
                    mailboxReadSecret = null,
                ),
            )
            assertEquals(409.toUShort(), errResponse.status)
            assertArrayEquals(byteArrayOf(0x63, 0x62, 0x61, 0x64), errResponse.body)

            assertThrows(SyncTransportException.Failed::class.java) {
                transport.send(
                    SyncRequest(
                        method = SyncMethod.GET,
                        url = "http://127.0.0.1:$port/big",
                        body = ByteArray(0),
                        proof = null,
                        mailboxReadSecret = null,
                    ),
                )
            }
        } finally {
            server.stop(0)
        }
    }
}
