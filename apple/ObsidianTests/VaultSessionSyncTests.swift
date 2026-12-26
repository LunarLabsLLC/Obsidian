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
    private let password = "correct horse battery staple 42"

    private func answer(_ answer: ((URLRequest) -> (Int, [String: String], Data))?) {
        StubSessionURLProtocol.lock.withLock { StubSessionURLProtocol.handler = answer }
    }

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
        if let session {
            session.lock()
            VaultSession.reset(directory: session.directory, service: session.service)
        }
        session = nil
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

    func testAnAccountVaultOpensAgainWithOnlyItsMasterPassword() throws {
        let created = try session.createAccount(password: password)
        XCTAssertNotNil(try session.pendingRecoveryKey())
        XCTAssertEqual(try session.secretKey(), created.secretKey)
        try session.confirmRecoveryKey()
        session.lock()

        XCTAssertThrowsError(try session.unlock(password: "not the password")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.WrongCredential)
        }
        try session.unlock(password: password)
        XCTAssertFalse(session.isLocked)
        XCTAssertFalse(try session.syncStatus().registered)
        XCTAssertNil(session.linkedServer)
    }

    func testAPendingSignUpSurvivesARestartAndALocalVaultHasNone() throws {
        let server = "https://vault.example.com"
        _ = try session.createAccount(password: password, server: server)
        try session.confirmRecoveryKey()
        session.lock()

        let restarted = try VaultSession(directory: session.directory, service: session.service)
        XCTAssertEqual(restarted.unfinishedSignUp, server)
        XCTAssertFalse(restarted.hasLocalPassword)
        try restarted.unlock(password: password)
        XCTAssertFalse(try restarted.syncStatus().registered)
        XCTAssertEqual(restarted.unfinishedSignUp, server, "a sign-up that never finished was forgotten")
        restarted.lock()

        let local = try VaultSession(
            directory: directory.appendingPathComponent("local", isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)"
        )
        _ = try local.create(password: password)
        XCTAssertNil(local.unfinishedSignUp)
        XCTAssertTrue(local.hasLocalPassword)
        local.lock()
    }

    func testARefusedSignInLeavesNoVaultAndNoSecretKey() throws {
        let created = try session.createAccount(password: password)
        let other = try VaultSession(
            directory: directory.appendingPathComponent("other", isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)",
            transport: HttpSyncTransport(protocolClasses: [StubSessionURLProtocol.self])
        )
        answer { _ in (503, [:], Data()) }

        XCTAssertThrowsError(
            try other.signInServer(
                serverUrl: "https://vault.example.com",
                accountId: created.accountId,
                secretKey: created.secretKey,
                password: password
            )
        )
        XCTAssertFalse(other.exists)
        XCTAssertThrowsError(try other.secretKey())

        XCTAssertThrowsError(
            try session.signInServer(
                serverUrl: "https://vault.example.com",
                accountId: created.accountId,
                secretKey: Data("S1-OTHER".utf8),
                password: password
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.AlreadyExists)
        }
        XCTAssertEqual(try session.secretKey(), created.secretKey, "a second sign-in replaced the Secret Key")
    }

    func testAReturnIsCheckedByTheRunningSignInOnly() throws {
        let returned = Data("https://portal.lunarlabs.dev/connect/obsidian/done?code=fake".utf8)
        answer { request in
            XCTFail("a wrong return reached \(request.url?.host() ?? "the network")")
            return (500, [:], Data())
        }
        XCTAssertThrowsError(try session.finishSignIn(returnUrl: returned)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SignInOver)
        }

        let page = try session.startSignIn()
        XCTAssertEqual(page.scheme, "https")
        XCTAssertThrowsError(
            try session.finishSignIn(returnUrl: Data("https://example.com/?code=fake".utf8))
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SignInReturnInvalid)
        }
        session.cancelSignIn()
        XCTAssertThrowsError(try session.finishSignIn(returnUrl: returned)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.SignInOver)
        }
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
        XCTAssertThrowsError(try session.recoveryClaims()) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
        let id = String(repeating: "ab", count: 16)
        XCTAssertThrowsError(try session.cancelRecovery(claimId: id)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
        XCTAssertThrowsError(try session.emergencyRequests()) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
        XCTAssertThrowsError(try session.denyEmergencyRequest(grantId: id)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NotAllowed)
        }
    }

    func testAccountSignsUpAndSyncsAcrossTwoSessionsAgainstLiveServer() throws {
        let server = ProcessInfo.processInfo.environment["OBSIDIAN_TEST_SERVER"]
        guard let server, !server.isEmpty else {
            throw XCTSkip("Set OBSIDIAN_TEST_SERVER to a disposable HTTPS Obsidian instance")
        }
        guard URL(string: server)?.scheme == "https" else {
            return XCTFail("The disposable server must use HTTPS")
        }

        let creator = try VaultSession(
            directory: directory.appendingPathComponent("creator", isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)"
        )
        let peerDirectory = directory.appendingPathComponent("peer", isDirectory: true)
        let peerService = "gg.scala.obsidian.test.\(UUID().uuidString)"
        let peer = try VaultSession(directory: peerDirectory, service: peerService)
        defer {
            peer.lock()
            creator.lock()
        }

        let password = "Synthetic integration test password 718"
        let created = try creator.createAccount(password: password)
        try creator.confirmRecoveryKey()
        _ = try creator.signUpServer(serverUrl: server, email: nil, secretKey: created.secretKey, password: password)
        let itemId = try creator.saveLogin(
            LoginInput(
                vaultId: creator.personalVaultId(),
                itemId: nil,
                title: "Live sync fixture",
                username: "fixture",
                password: nil,
                website: "",
                note: ""
            )
        )
        _ = try creator.syncNow()

        _ = try peer.signInServer(
            serverUrl: server,
            accountId: created.accountId,
            secretKey: created.secretKey,
            password: password
        )
        XCTAssertEqual(try peer.accountId(), created.accountId)
        XCTAssertEqual(try peer.items(query: "Live sync fixture").map(\.itemId), [itemId])

        let secondTitle = "Created after peer bootstrap"
        let secondItemId = try creator.saveLogin(
            LoginInput(
                vaultId: creator.personalVaultId(),
                itemId: nil,
                title: secondTitle,
                username: "fixture",
                password: nil,
                website: "",
                note: ""
            )
        )
        _ = try creator.syncNow()
        XCTAssertTrue(try peer.items(query: secondTitle).isEmpty)
        _ = try peer.syncNow()
        XCTAssertEqual(try peer.items(query: secondTitle).map(\.itemId), [secondItemId])

        peer.lock()
        let reopened = try VaultSession(directory: peerDirectory, service: peerService)
        defer { reopened.lock() }
        try reopened.unlock(secretKey: created.secretKey, password: password)
        XCTAssertEqual(try reopened.items(query: secondTitle).map(\.itemId), [secondItemId])
    }
}
