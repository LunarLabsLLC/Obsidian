package gg.scala.obsidian.android.vault

import com.sun.net.httpserver.HttpServer
import gg.scala.obsidian.ffi.SyncMethod
import gg.scala.obsidian.ffi.SyncRequest
import gg.scala.obsidian.ffi.SyncTransportException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.UnknownHostException
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.TimeUnit.NANOSECONDS
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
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
    fun putSendsTheCborBodyAsPut() {
        val observedMethod = AtomicReference<String>()
        val observedContentType = AtomicReference<String>()
        val observedBody = AtomicReference<ByteArray>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/confirmation") { exchange ->
            observedMethod.set(exchange.requestMethod)
            observedContentType.set(exchange.requestHeaders.getFirst("Content-Type"))
            observedBody.set(exchange.requestBody.readBytes())
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }
        server.start()
        try {
            val payload = byteArrayOf(0x0a, 0x0b, 0x0c)
            val response = HttpSyncTransport(allowLoopbackHttp = true).send(
                SyncRequest(
                    method = SyncMethod.PUT,
                    url = "http://127.0.0.1:${server.address.port}/confirmation",
                    body = payload,
                    proof = "proof-token",
                    mailboxReadSecret = null,
                ),
            )
            assertEquals(204.toUShort(), response.status)
            assertEquals("PUT", observedMethod.get())
            assertEquals(HttpSyncTransport.CBOR_MEDIA_TYPE, observedContentType.get())
            assertArrayEquals(payload, observedBody.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun ticketAndJsonRequestsUseTheirOwnHeaders() {
        val observedTicket = AtomicReference<String>()
        val observedContentType = AtomicReference<String>()
        val observedAccept = AtomicReference<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/token") { exchange ->
            observedTicket.set(exchange.requestHeaders.getFirst(HttpSyncTransport.TICKET_HEADER))
            observedContentType.set(exchange.requestHeaders.getFirst("Content-Type"))
            observedAccept.set(exchange.requestHeaders.getFirst("Accept"))
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }
        server.start()
        try {
            val transport = HttpSyncTransport(allowLoopbackHttp = true)
            val request = SyncRequest(
                method = SyncMethod.POST,
                url = "http://127.0.0.1:${server.address.port}/token",
                body = byteArrayOf(1),
                proof = null,
                mailboxReadSecret = null,
            )
            transport.send(request.copy(json = true))
            assertEquals(HttpSyncTransport.JSON_MEDIA_TYPE, observedContentType.get())
            assertEquals(HttpSyncTransport.JSON_MEDIA_TYPE, observedAccept.get())
            assertEquals(null, observedTicket.get())
            transport.send(request.copy(ticket = byteArrayOf(-1, -2, -3, -4)))
            assertEquals(HttpSyncTransport.CBOR_MEDIA_TYPE, observedContentType.get())
            assertEquals("__79_A", observedTicket.get())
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
    fun stalledDnsHoldsFiveCallSlotsAfterCallerDeadlinesUntilCallbacksComplete() {
        val dnsStarted = CountDownLatch(5)
        val releaseDns = CountDownLatch(1)
        val recoveryStarted = CountDownLatch(5)
        val releaseRecoveryDns = CountDownLatch(1)
        val transport = HttpSyncTransport(
            allowLoopbackHttp = true,
            requestTimeoutMs = 5_000,
            dnsLookup = {
                if (it == "localhost") {
                    dnsStarted.countDown()
                    releaseDns.await()
                } else {
                    recoveryStarted.countDown()
                    releaseRecoveryDns.await()
                }
                throw UnknownHostException(it)
            },
        )
        val request = SyncRequest(
            method = SyncMethod.GET,
            url = "http://localhost:8080/v1/info",
            body = ByteArray(0),
            proof = null,
            mailboxReadSecret = null,
        )
        val probe = request.copy(url = "https://admission.test/v1/info")

        fun expectFailure(syncRequest: SyncRequest) {
            assertThrows(SyncTransportException.Failed::class.java) {
                transport.send(syncRequest)
            }
        }

        val callers = Executors.newFixedThreadPool(5) { task ->
            Thread(task).apply { isDaemon = true }
        }
        try {
            val stalled = List(5) { callers.submit { expectFailure(request) } }
            assertTrue("Five DNS lookups did not start", dnsStarted.await(5, SECONDS))
            stalled.forEach { it.get(7, SECONDS) }

            callers.submit { expectFailure(probe) }.get(2, SECONDS)
            assertEquals("Sixth call reached DNS", 5L, recoveryStarted.count)

            releaseDns.countDown()
            val recovered = List(5) {
                callers.submit {
                    while (!releaseRecoveryDns.await(10, MILLISECONDS)) {
                        expectFailure(probe)
                    }
                }
            }
            assertTrue("Five call slots did not recover", recoveryStarted.await(2, SECONDS))
            releaseRecoveryDns.countDown()
            recovered.forEach { it.get(5, SECONDS) }
        } finally {
            releaseDns.countDown()
            releaseRecoveryDns.countDown()
            callers.shutdownNow()
        }
    }

    @Test
    fun mutationsDoNotRetryWhenServerReturns503WithRetryAfterZero() {
        val requests = AtomicInteger(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/mutation") { exchange ->
            requests.incrementAndGet()
            exchange.requestBody.use { it.readBytes() }
            exchange.responseHeaders.add("Retry-After", "0")
            exchange.sendResponseHeaders(503, -1)
            exchange.close()
        }
        server.start()
        try {
            val transport = HttpSyncTransport(allowLoopbackHttp = true)
            for (method in listOf(SyncMethod.POST, SyncMethod.PUT, SyncMethod.DELETE)) {
                requests.set(0)
                val response = transport.send(
                    SyncRequest(
                        method = method,
                        url = "http://127.0.0.1:${server.address.port}/mutation",
                        body = if (method == SyncMethod.DELETE) ByteArray(0) else byteArrayOf(0xa0.toByte()),
                        proof = null,
                        mailboxReadSecret = null,
                    ),
                )
                assertEquals(503.toUShort(), response.status)
                assertEquals("$method requests received by server", 1, requests.get())
            }
        } finally {
            server.stop(0)
        }
    }

    @Test(timeout = 300_000)
    fun slowResponseBodyExceedsTotalRequestDeadline() {
        val deadlinesMs = generateSequence(1_000) { it * 2 }.take(7)
        assertTrue(deadlinesMs.any { bytesTrickledWhenDeadlineEndsRequest(it) > 1 })
    }

    private fun bytesTrickledWhenDeadlineEndsRequest(deadlineMs: Int): Int {
        val trickled = AtomicInteger(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/slow") { exchange ->
            try {
                exchange.sendResponseHeaders(200, 0)
                while (true) {
                    exchange.responseBody.write(0x42)
                    exchange.responseBody.flush()
                    trickled.incrementAndGet()
                    Thread.sleep(50)
                }
            } catch (_: IOException) {
            } finally {
                exchange.close()
            }
        }
        server.start()
        try {
            val transport = HttpSyncTransport(
                allowLoopbackHttp = true,
                readTimeoutMs = 0,
                requestTimeoutMs = deadlineMs,
            )
            val start = System.nanoTime()
            assertThrows(SyncTransportException.Failed::class.java) {
                transport.send(
                    SyncRequest(
                        method = SyncMethod.GET,
                        url = "http://127.0.0.1:${server.address.port}/slow",
                        body = ByteArray(0),
                        proof = null,
                        mailboxReadSecret = null,
                    ),
                )
            }
            val trickledInTime = trickled.get()
            val elapsedMs = NANOSECONDS.toMillis(System.nanoTime() - start)
            assertTrue("Request took ${elapsedMs}ms", elapsedMs >= deadlineMs)
            return trickledInTime
        } finally {
            server.stop(0)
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
