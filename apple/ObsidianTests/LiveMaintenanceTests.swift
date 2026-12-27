#if os(macOS)
import Foundation
import ObsidianVault
import os
import Security
import XCTest

@testable import Obsidian

private final class FixtureTrustDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let host: String
    let port: Int
    private let anchor: SecCertificate

    init(host: String, port: Int, anchor: SecCertificate) {
        self.host = host
        self.port = port
        self.anchor = anchor
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              space.protocol?.lowercased() == "https",
              space.host.lowercased() == host,
              space.port == port,
              let trust = space.serverTrust,
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, space.host as CFString)) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil)
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private final class FixtureHTTPTransport: SyncTransport, @unchecked Sendable {
    private let delegate: FixtureTrustDelegate
    private let session: URLSession

    init(host: String, port: Int, caPath: String) throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: caPath))
        var format = SecExternalFormat.formatX509Cert
        var type = SecExternalItemType.itemTypeCertificate
        var items: CFArray?
        let status = SecItemImport(data as CFData, nil, &format, &type, [], nil, nil, &items)
        let certificates = try XCTUnwrap(items as? [SecCertificate], "Read OBSIDIAN_FIXTURE_CA (status \(status))")
        guard status == errSecSuccess, certificates.count == 1, let anchor = certificates.first else {
            throw URLError(.serverCertificateUntrusted)
        }

        let delegate = FixtureTrustDelegate(host: host, port: port, anchor: anchor)
        self.delegate = delegate
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = HttpSyncTransport.defaultTimeoutSeconds
        configuration.timeoutIntervalForResource = HttpSyncTransport.defaultTimeoutSeconds
        session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    func send(request: SyncRequest) throws -> SyncResponse {
        guard let components = URLComponents(string: request.url),
              components.scheme?.lowercased() == "https",
              components.host?.lowercased() == delegate.host,
              (components.port ?? 443) == delegate.port,
              components.user == nil, components.password == nil, components.fragment == nil,
              let url = components.url
        else {
            throw SyncTransportError.Failed
        }

        var message = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        message.setValue(HttpSyncTransport.cborMediaType, forHTTPHeaderField: "Accept")
        message.setValue(request.proof, forHTTPHeaderField: HttpSyncTransport.proofHeader)
        if let secret = request.mailboxReadSecret {
            let token = secret.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            message.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        switch request.method {
        case .get:
            message.httpMethod = "GET"
        case .delete:
            message.httpMethod = "DELETE"
        case .post, .put:
            message.httpMethod = request.method == .put ? "PUT" : "POST"
            message.setValue(HttpSyncTransport.cborMediaType, forHTTPHeaderField: "Content-Type")
            message.httpBody = request.body
        }

        let result = OSAllocatedUnfairLock<(UInt16, Data)?>(initialState: nil)
        let completed = DispatchSemaphore(value: 0)
        session.dataTask(with: message) { data, response, error in
            defer { completed.signal() }
            guard error == nil, let response = response as? HTTPURLResponse,
                  (100...599).contains(response.statusCode), !(300...399).contains(response.statusCode)
            else { return }

            let body = data ?? Data()
            guard body.count <= HttpSyncTransport.defaultMaxResponseBytes else { return }
            result.withLock { $0 = (UInt16(response.statusCode), body) }
        }.resume()
        completed.wait()
        guard let (status, body) = result.withLock({ $0 }) else {
            throw SyncTransportError.Failed
        }
        return SyncResponse(status: status, body: body)
    }
}

private final class LiveMaintenanceTransport: SyncTransport, @unchecked Sendable {
    private let https: any SyncTransport
    private let lock = NSLock()
    private var nextCommit: (@Sendable () throws -> Void)?
    private var statuses: [UInt16] = []

    init(https: any SyncTransport) {
        self.https = https
    }

    var commitStatuses: [UInt16] { lock.withLock { statuses } }

    func beforeNextCommit(_ action: @escaping @Sendable () throws -> Void) {
        lock.withLock { nextCommit = action }
    }

    func send(request: SyncRequest) throws -> SyncResponse {
        guard case .post = request.method, request.url.hasSuffix("/commits") else {
            return try https.send(request: request)
        }
        let action = lock.withLock {
            let action = nextCommit
            nextCommit = nil
            return action
        }
        do {
            try action?()
        } catch {
            XCTFail("Could not prepare the maintenance race: \(error)")
            throw SyncTransportError.Failed
        }
        let response = try https.send(request: request)
        lock.withLock { statuses.append(response.status) }
        return response
    }
}

final class LiveMaintenanceTests: XCTestCase {
    @MainActor
    func testVerifiedPullAndExplicitRetryAgainstLiveServer() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["OBSIDIAN_TEST_SERVER"], !server.isEmpty else {
            throw XCTSkip("Set OBSIDIAN_TEST_SERVER to a disposable HTTPS Obsidian instance")
        }
        guard let origin = URLComponents(string: server),
              origin.scheme?.lowercased() == "https",
              let host = origin.host?.lowercased(), !host.isEmpty,
              origin.user == nil, origin.password == nil, origin.fragment == nil,
              origin.url != nil
        else {
            return XCTFail("OBSIDIAN_TEST_SERVER must identify an HTTPS fixture")
        }
        let https: any SyncTransport
        if let caPath = environment["OBSIDIAN_FIXTURE_CA"] {
            https = try FixtureHTTPTransport(host: host, port: origin.port ?? 443, caPath: caPath)
        } else {
            https = HttpSyncTransport()
        }
        let control = try XCTUnwrap(environment["OBSIDIAN_TEST_MAINTENANCE_COMMAND"])
        let banner = "Synthetic maintenance acceptance"
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("obsidian-live-maintenance-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let transport = LiveMaintenanceTransport(https: https)
        let local = try VaultSession(
            directory: directory.appendingPathComponent("local", isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)",
            transport: transport
        )
        let peer = try VaultSession(
            directory: directory.appendingPathComponent("peer", isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)",
            transport: https
        )
        defer {
            local.lock()
            peer.lock()
        }

        let password = "Synthetic integration test password 718"
        let created = try local.createAccount(password: password)
        try local.confirmRecoveryKey()
        _ = try local.signUpServer(serverUrl: server, secretKey: created.secretKey, password: password)
        let model = AppModel(session: local, watchDeviceLock: false, biometry: nil)
        model.phase = .open
        await model.refresh()
        model.newLogin()
        model.editing?.title = "Seed login"
        await model.save(try XCTUnwrap(model.editing))
        let seedID = try XCTUnwrap(model.items.first?.itemId)
        await model.syncNow()
        XCTAssertEqual(model.syncState, .synced)

        _ = try peer.signInServer(
            serverUrl: server, accountId: created.accountId, secretKey: created.secretKey, password: password
        )
        XCTAssertEqual(try peer.items(query: "Seed login").map(\.itemId), [seedID])
        let remoteTitle = "Peer login"
        let remoteID = try peer.saveLogin(LoginInput(
            vaultId: peer.personalVaultId(), itemId: nil, title: remoteTitle,
            username: "fixture", password: nil, website: "", note: ""
        ))

        let queuedQuery = "Queued login"
        model.newLogin()
        model.editing?.title = queuedQuery
        await model.save(try XCTUnwrap(model.editing))
        let queuedID = try XCTUnwrap(model.items.first(where: { $0.title == queuedQuery })?.itemId)
        XCTAssertFalse(model.items.contains { $0.itemId == remoteID })

        var needsCleanup = true
        defer {
            if needsCleanup {
                do {
                    try Self.maintenance(control, ["off"])
                } catch {
                    XCTFail("Could not restore the disposable fixture: \(error)")
                }
            }
        }
        let beforeRefusal = transport.commitStatuses
        transport.beforeNextCommit {
            guard case .synced = try peer.syncNow() else {
                throw SyncTransportError.Failed
            }
            try Self.maintenance(control, ["on", "--message", banner])
        }
        await model.syncNow()

        let afterRefusal = transport.commitStatuses
        XCTAssertEqual(afterRefusal, beforeRefusal + [503])
        XCTAssertEqual(model.syncState, .maintenance(banner))
        XCTAssertEqual(model.items.first(where: { $0.itemId == remoteID })?.title, remoteTitle)
        XCTAssertEqual(model.items.first(where: { $0.itemId == queuedID })?.title, queuedQuery)

        let queued = try XCTUnwrap(model.items.first(where: { $0.itemId == queuedID }))
        await model.open(queued)
        model.editSelected()
        let revisedTitle = "Queued login revised"
        model.editing?.title = revisedTitle
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(model.items.first(where: { $0.itemId == queuedID })?.title, revisedTitle)
        guard case .maintenance = try peer.syncNow() else {
            return XCTFail("The peer should see maintenance before the fixture is reopened")
        }
        XCTAssertTrue(try peer.items(query: queuedQuery).isEmpty)

        model.lock()
        let reopened = try VaultSession(directory: local.directory, service: local.service, transport: transport)
        defer { reopened.lock() }
        try reopened.unlock(secretKey: created.secretKey, password: password)
        XCTAssertEqual(try reopened.items(query: revisedTitle).map(\.itemId), [queuedID])
        let reopenedModel = AppModel(session: reopened, watchDeviceLock: false, biometry: nil)
        reopenedModel.phase = .open
        await reopenedModel.syncNow()
        XCTAssertEqual(reopenedModel.syncState, .maintenance(banner))
        XCTAssertEqual(transport.commitStatuses, afterRefusal)

        try Self.maintenance(control, ["off"])
        needsCleanup = false
        guard case .synced = try peer.syncNow() else {
            return XCTFail("The peer should be able to sync after maintenance")
        }
        XCTAssertTrue(try peer.items(query: queuedQuery).isEmpty)
        await reopenedModel.syncNow()
        XCTAssertEqual(reopenedModel.syncState, .synced)
        guard case .synced = try peer.syncNow() else {
            return XCTFail("The peer should be able to pull the retried commit")
        }
        XCTAssertEqual(try peer.items(query: revisedTitle).map(\.itemId), [queuedID])
    }

    private static func maintenance(_ control: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [control] + arguments
        try process.run()
        process.waitUntilExit()
        if process.terminationReason != .exit || process.terminationStatus != 0 {
            throw NSError(domain: "ObsidianMaintenanceControl", code: Int(process.terminationStatus))
        }
    }
}
#endif
