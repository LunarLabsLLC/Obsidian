import Foundation
import ObsidianVault
import XCTest

private final class StubSessionURLProtocol: URLProtocol {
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

final class VaultSessionSyncTests: XCTestCase {
    private var directory: URL!
    private var session: VaultSession!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("obsidian-sync-session-test-\(UUID().uuidString)", isDirectory: true)
        let transport = HttpSyncTransport(protocolClasses: [StubSessionURLProtocol.self])
        session = try VaultSession(
            directory: directory,
            service: "gg.scala.obsidian.test.\(UUID().uuidString)",
            transport: transport
        )
    }

    override func tearDown() {
        StubSessionURLProtocol.lock.lock()
        StubSessionURLProtocol.handler = nil
        StubSessionURLProtocol.lock.unlock()
        session?.lock()
        session = nil
        if let directory {
            try? FileManager.default.removeItem(at: directory)
        }
        super.tearDown()
    }

    func testNewVaultSyncStatusIsUnlinked() throws {
        _ = try session.create(password: "correct horse battery staple 42")
        try session.confirmRecoveryKey()
        let status = try session.syncStatus()
        XCTAssertEqual(status.accountId.count, 32)
        XCTAssertNil(status.serverUrl)
        XCTAssertFalse(status.registered)
        XCTAssertEqual(status.vaults.count, 1)
    }

    func testServerInfoRejectsInsecureUrlAndSurfacesHttpAndRedirectErrors() {
        XCTAssertThrowsError(try session.serverInfo(serverUrl: "http://vault.example.com")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.InvalidInput)
        }

        StubSessionURLProtocol.lock.lock()
        StubSessionURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/v1/info")
            return (503, [:], Data())
        }
        StubSessionURLProtocol.lock.unlock()
        XCTAssertThrowsError(try session.serverInfo(serverUrl: "https://vault.example.com")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SyncHttp(status: 503))
        }

        StubSessionURLProtocol.lock.lock()
        StubSessionURLProtocol.handler = { _ in
            (302, ["Location": "https://other.example.com/v1/info"], Data())
        }
        StubSessionURLProtocol.lock.unlock()
        XCTAssertThrowsError(try session.serverInfo(serverUrl: "https://vault.example.com")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SyncTransport)
        }
    }

    func testCreateAccountUnlockWithSecretKeyAndValidateServerAuth() throws {
        let password = "correct horse battery staple 42"
        let created = try session.createAccount(password: password)
        XCTAssertEqual(created.accountId.count, 32)
        XCTAssertEqual(try session.accountId(), created.accountId)
        try session.confirmRecoveryKey()

        session.lock()
        XCTAssertThrowsError(try session.unlock(secretKey: created.secretKey, password: "wrong password")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.WrongCredential)
        }
        try session.unlock(secretKey: created.secretKey, password: password)
        XCTAssertFalse(session.isLocked)

        XCTAssertThrowsError(
            try session.signUpServer(
                serverUrl: "http://vault.example.com",
                email: nil,
                secretKey: created.secretKey,
                password: password
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.InvalidInput)
        }

        XCTAssertThrowsError(
            try session.signUpServer(
                serverUrl: "https://vault.example.com",
                email: "user@example.com",
                secretKey: created.secretKey,
                password: password
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SyncTransport)
        }

        XCTAssertThrowsError(try session.accountDeletionStatus()) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
        XCTAssertThrowsError(
            try session.scheduleAccountDeletion(secretKey: created.secretKey, password: password)
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
        XCTAssertThrowsError(try session.cancelAccountDeletion()) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
    }
}
