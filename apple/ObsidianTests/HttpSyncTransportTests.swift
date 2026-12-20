import Foundation
import ObsidianVault
import XCTest

private final class StubSyncURLProtocol: URLProtocol {
    static let lock = NSLock()
    static var handler: ((URLRequest) -> (Int, [String: String], Data))?
    static var stalledBody: (extraChunk: Data, stopped: XCTestExpectation)?
    private var stopped: XCTestExpectation?

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.lock.lock()
        let current = Self.handler
        let stalledBody = Self.stalledBody
        stopped = stalledBody?.stopped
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
        if let stalledBody {
            client?.urlProtocol(self, didLoad: stalledBody.extraChunk)
        } else {
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {
        Self.lock.lock()
        let stopped = self.stopped
        self.stopped = nil
        Self.lock.unlock()
        stopped?.fulfill()
    }
}

final class HttpSyncTransportTests: XCTestCase {
    override func tearDown() {
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = nil
        StubSyncURLProtocol.stalledBody = nil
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

    func testOversizedStreamIsCancelledBeforeItFinishes() {
        let stopped = expectation(description: "URLProtocol stopped loading")
        let returned = expectation(description: "send returned a transport failure")
        StubSyncURLProtocol.lock.lock()
        StubSyncURLProtocol.handler = { _ in (200, [:], Data([1, 2, 3, 4])) }
        StubSyncURLProtocol.stalledBody = (Data([5]), stopped)
        StubSyncURLProtocol.lock.unlock()

        let transport = HttpSyncTransport(
            timeoutSeconds: 10,
            maxResponseBytes: 4,
            protocolClasses: [StubSyncURLProtocol.self]
        )
        DispatchQueue.global().async {
            defer { returned.fulfill() }
            do {
                _ = try transport.send(
                    request: SyncRequest(
                        method: .get,
                        url: "https://sync.example.com/v1/info",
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

        wait(for: [stopped], timeout: 3)
        wait(for: [returned], timeout: 10)
    }
}
