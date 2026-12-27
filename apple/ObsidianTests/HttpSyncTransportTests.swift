import Foundation
import Network
import ObsidianVault
import XCTest

private final class StubSyncURLProtocol: URLProtocol {
    static let lock = NSLock()
    static var handler: ((URLRequest) -> (Int, [String: String], Data))?

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.lock.lock()
        let current = Self.handler
        Self.lock.unlock()
        guard let url = request.url, let current else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let (status, headers, body) = current(request)
        guard let response = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        ) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        if (300...399).contains(status),
           let location = headers["Location"],
           let target = URL(string: location, relativeTo: url)
        {
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: target), redirectResponse: response)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class HttpSyncTransportTests: XCTestCase {
    override func tearDown() {
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = nil
        StubSyncURLProtocol.lock.unlock()
        super.tearDown()
    }

    private func readBody(_ request: URLRequest) -> Data {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else {
            return Data()
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 1024)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count <= 0 {
                break
            }
            data.append(buffer, count: count)
        }
        return data
    }

    func testPostForwardsHeadersAndCborBody() throws {
        var observedProof: String?
        var observedAuth: String?
        var observedContentType: String?
        var observedAccept: String?
        var observedBody = Data()
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { [self] request in
            observedProof = request.value(forHTTPHeaderField: HttpSyncTransport.proofHeader)
            observedAuth = request.value(forHTTPHeaderField: "Authorization")
            observedContentType = request.value(forHTTPHeaderField: "Content-Type")
            observedAccept = request.value(forHTTPHeaderField: "Accept")
            observedBody = self.readBody(request)
            return (200, [:], Data([0xa1, 0x61, 0x76, 0x01]))
        }
        StubSyncURLProtocol.lock.unlock()

        let secret = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let payload = Data([0x0a, 0x0b, 0x0c])
        let transport = HttpSyncTransport(protocolClasses: [StubSyncURLProtocol.self])
        let response = try transport.send(
            request: SyncRequest(
                method: .post,
                url: "https://sync.example.com/v1/mailbox",
                body: payload,
                proof: "proof-token",
                mailboxReadSecret: secret
            )
        )

        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(response.body, Data([0xa1, 0x61, 0x76, 0x01]))
        XCTAssertEqual(observedProof, "proof-token")
        let expectedToken = secret.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(observedAuth, "Bearer \(expectedToken)")
        XCTAssertEqual(observedContentType, HttpSyncTransport.cborMediaType)
        XCTAssertEqual(observedAccept, HttpSyncTransport.cborMediaType)
        XCTAssertEqual(observedBody, payload)
    }

    func testPutSendsTheCborBodyAsPut() throws {
        var observedMethod: String?
        var observedContentType: String?
        var observedBody = Data()
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { [self] request in
            observedMethod = request.httpMethod
            observedContentType = request.value(forHTTPHeaderField: "Content-Type")
            observedBody = self.readBody(request)
            return (204, [:], Data())
        }
        StubSyncURLProtocol.lock.unlock()

        let payload = Data([0x0a, 0x0b, 0x0c])
        let transport = HttpSyncTransport(protocolClasses: [StubSyncURLProtocol.self])
        let response = try transport.send(
            request: SyncRequest(
                method: .put,
                url: "https://sync.example.com/confirmation",
                body: payload,
                proof: "proof-token",
                mailboxReadSecret: nil
            )
        )

        XCTAssertEqual(response.status, 204)
        XCTAssertEqual(observedMethod, "PUT")
        XCTAssertEqual(observedContentType, HttpSyncTransport.cborMediaType)
        XCTAssertEqual(observedBody, payload)
    }

    func testTicketAndJsonRequestsUseTheirOwnHeaders() throws {
        var observedTicket: String?
        var observedContentType: String?
        var observedAccept: String?
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { request in
            observedTicket = request.value(forHTTPHeaderField: HttpSyncTransport.ticketHeader)
            observedContentType = request.value(forHTTPHeaderField: "Content-Type")
            observedAccept = request.value(forHTTPHeaderField: "Accept")
            return (200, [:], Data())
        }
        StubSyncURLProtocol.lock.unlock()

        let transport = HttpSyncTransport(protocolClasses: [StubSyncURLProtocol.self])
        var request = SyncRequest(
            method: .post,
            url: "https://sync.example.com/token",
            body: Data([1]),
            proof: nil,
            mailboxReadSecret: nil,
            json: true
        )
        _ = try transport.send(request: request)
        XCTAssertEqual(observedContentType, HttpSyncTransport.jsonMediaType)
        XCTAssertEqual(observedAccept, HttpSyncTransport.jsonMediaType)
        XCTAssertNil(observedTicket)

        request.json = false
        request.ticket = Data([0xff, 0xfe, 0xfd, 0xfc])
        _ = try transport.send(request: request)
        XCTAssertEqual(observedContentType, HttpSyncTransport.cborMediaType)
        XCTAssertEqual(observedTicket, "__79_A")
    }

    func testRedirectsAreRefusedWithoutFollowingTarget() {
        var targetReached = false
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { request in
            if request.url?.path == "/target" {
                targetReached = true
                return (200, [:], Data())
            }
            return (302, ["Location": "https://sync.example.com/target"], Data())
        }
        StubSyncURLProtocol.lock.unlock()

        let transport = HttpSyncTransport(protocolClasses: [StubSyncURLProtocol.self])
        XCTAssertThrowsError(
            try transport.send(
                request: SyncRequest(
                    method: .get,
                    url: "https://sync.example.com/start",
                    body: Data(),
                    proof: nil,
                    mailboxReadSecret: nil
                )
            )
        ) { error in
            XCTAssertTrue(error is SyncTransportError)
        }
        XCTAssertFalse(targetReached)
    }

    func testNonHttpsAndNonLoopbackHttpAreRefused() {
        let strict = HttpSyncTransport(protocolClasses: [StubSyncURLProtocol.self])
        let loopback = HttpSyncTransport(allowLoopbackHttp: true, protocolClasses: [StubSyncURLProtocol.self])
        for url in ["http://127.0.0.1:8080/v1/info", "http://example.com/v1/info", "file:///etc/hosts"] {
            XCTAssertThrowsError(
                try strict.send(
                    request: SyncRequest(
                        method: .get,
                        url: url,
                        body: Data(),
                        proof: nil,
                        mailboxReadSecret: nil
                    )
                )
            )
        }
        XCTAssertThrowsError(
            try loopback.send(
                request: SyncRequest(
                    method: .get,
                    url: "http://example.com/v1/info",
                    body: Data(),
                    proof: nil,
                    mailboxReadSecret: nil
                )
            )
        )
    }

    func testErrorBodiesReturnStatusAndOversizedRepliesAreRefused() throws {
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { request in
            if request.url?.path == "/big" {
                return (200, [:], Data(repeating: 0x42, count: 1024))
            }
            return (409, [:], Data([0x63, 0x62, 0x61, 0x64]))
        }
        StubSyncURLProtocol.lock.unlock()

        let transport = HttpSyncTransport(
            allowLoopbackHttp: true,
            maxResponseBytes: 4,
            protocolClasses: [StubSyncURLProtocol.self]
        )
        let errResponse = try transport.send(
            request: SyncRequest(
                method: .get,
                url: "http://127.0.0.1:8080/err",
                body: Data(),
                proof: nil,
                mailboxReadSecret: nil
            )
        )
        XCTAssertEqual(errResponse.status, 409)
        XCTAssertEqual(errResponse.body, Data([0x63, 0x62, 0x61, 0x64]))

        XCTAssertThrowsError(
            try transport.send(
                request: SyncRequest(
                    method: .get,
                    url: "http://127.0.0.1:8080/big",
                    body: Data(),
                    proof: nil,
                    mailboxReadSecret: nil
                )
            )
        ) { error in
            XCTAssertTrue(error is SyncTransportError)
        }
    }

    func testOversizedStreamIsCancelledBeforeItFinishes() throws {
        let queue = DispatchQueue(label: "obsidian.test.http-response")
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        defer { listener.cancel() }

        let ready = expectation(description: "loopback listener is ready")
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        let cap = 32 * 1024
        let responded = expectation(description: "server sent the oversized partial response")
        let partial = Data(repeating: 0x61, count: 3 * cap)
        let headers = Data("HTTP/1.1 200 OK\r\nContent-Length: \(8 * cap)\r\n\r\n".utf8)
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, error in
                guard error == nil else { return }
                connection.send(content: headers + partial, completion: .contentProcessed { error in
                    if let error { XCTFail("Could not send the partial response: \(error)") }
                    responded.fulfill()
                })
            }
            queue.asyncAfter(deadline: .now() + 15) { connection.cancel() }
        }
        listener.start(queue: queue)
        wait(for: [ready], timeout: 5)
        let port = try XCTUnwrap(listener.port)

        let transport = HttpSyncTransport(allowLoopbackHttp: true, timeoutSeconds: 10, maxResponseBytes: cap)
        let returned = expectation(description: "send returned before the stalled response timed out")
        DispatchQueue.global().async {
            defer { returned.fulfill() }
            do {
                _ = try transport.send(
                    request: SyncRequest(
                        method: .get,
                        url: "http://127.0.0.1:\(port.rawValue)/v1/info",
                        body: Data(),
                        proof: nil,
                        mailboxReadSecret: nil
                    )
                )
                XCTFail("Expected the oversized response to fail")
            } catch SyncTransportError.Failed {
            } catch {
                XCTFail("Unexpected error: \(error)")
            }
        }
        wait(for: [responded, returned], timeout: 5)
    }
}
