import CryptoKit
import Security
import XCTest

@testable import ObsidianVault

private let password = "long master password"

private final class MemoryKeys: UnlockKeys, @unchecked Sendable {
    private(set) var key: DeviceKey?

    func create() throws -> DeviceKey {
        let created = DeviceKey.wrapping(key: KeychainUnlockKey(SymmetricKey(size: .bits256)))
        key = created
        return created
    }

    func load(reason: String) async throws -> DeviceKey {
        guard let key else { throw DeviceKeyError.Invalidated }
        return key
    }

    func remove() -> OSStatus {
        defer { key = nil }
        return key == nil ? errSecItemNotFound : errSecSuccess
    }
}

private final class ScriptedTransport: SyncTransport, @unchecked Sendable {
    enum Answer { case accepted, refused, lost }

    var answers: [Answer] = []
    private(set) var requests = 0

    func send(request: SyncRequest) throws -> SyncResponse {
        requests += 1
        switch answers.isEmpty ? .accepted : answers.removeFirst() {
        case .accepted: return SyncResponse(status: 200, body: Data())
        case .refused: return SyncResponse(status: 403, body: Data())
        case .lost: throw SyncTransportError.Failed
        }
    }
}

private final class LinkedStore: ObsidianStore, @unchecked Sendable {
    var hidesAfterAFailure = false
    var unreadable = false

    override func unlockMethods() throws -> UnlockMethods {
        guard !unreadable else { throw ObsidianError.Storage }
        return try super.unlockMethods()
    }

    override func enrolDevice(key: DeviceKey, credential: Credential?, transport: (any SyncTransport)?) throws {
        guard let transport else { throw ObsidianError.RotationRequired }
        try overSync(transport) {
            try super.enrolDevice(key: key, credential: credential, transport: nil)
        }
    }

    override func removeDevice(credential: Credential, transport: (any SyncTransport)?) throws {
        guard let transport else { throw ObsidianError.SyncRequired }
        try overSync(transport) {
            try super.removeDevice(credential: credential, transport: nil)
        }
    }

    private func overSync(_ transport: any SyncTransport, change: () throws -> Void) throws {
        try send(over: transport)
        try change()
        try send(over: transport)
    }

    private func send(over transport: any SyncTransport) throws {
        let request = SyncRequest(
            method: .post,
            url: "https://vault.example.com/v1/registry",
            body: Data(),
            proof: nil,
            mailboxReadSecret: nil,
            ticket: nil,
            json: false
        )
        guard let response = try? transport.send(request: request) else {
            unreadable = hidesAfterAFailure
            throw ObsidianError.SyncTransport
        }
        guard response.status == 200 else { throw ObsidianError.SyncHttp(status: response.status) }
    }
}

final class VaultSessionDeviceUnlockTests: XCTestCase {
    private var directory: URL!
    private var session: VaultSession!
    private var linked: LinkedStore!
    private let keys = MemoryKeys()
    private let transport = ScriptedTransport()

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("obsidian-device-unlock-test-\(UUID().uuidString)", isDirectory: true)
        linked = LinkedStore(path: directory.appendingPathComponent("vault.sqlite").path)
        session = try open(linked)
        _ = try session.create(password: password)
        try session.confirmRecoveryKey()
    }

    override func tearDown() {
        session.lock()
        session = nil
        linked = nil
        try? FileManager.default.removeItem(at: directory)
    }

    private func open(_ store: ObsidianStore) throws -> VaultSession {
        try VaultSession(directory: directory, service: "", transport: transport, keys: keys, store: store)
    }

    private func turnOn() throws {
        _ = try session.enrolBiometrics(password: password)
    }

    private func turnOff() throws {
        try session.removeBiometrics(password: password)
    }

    private func assertOn(_ step: String = "", line: UInt = #line) async throws {
        XCTAssertTrue(session.biometricUnlockReady, step, line: line)
        session.lock()
        try await session.unlockWithBiometrics(reason: "")
        XCTAssertFalse(session.isLocked, step, line: line)
    }

    private func assertOff(_ step: String = "", line: UInt = #line) {
        XCTAssertFalse(session.biometricUnlockReady, step, line: line)
        XCTAssertNil(keys.key, step, line: line)
    }

    func testALinkedPhoneTurnsDeviceUnlockOnAndOffOverItsConnection() async throws {
        try turnOn()
        XCTAssertEqual(transport.requests, 2)
        try await assertOn()

        try turnOff()
        XCTAssertEqual(transport.requests, 4)
        assertOff()
    }

    func testAChangeTheServerAcceptedStaysWhenTheDownloadAfterItFails() async throws {
        transport.answers = [.accepted, .lost]
        try turnOn()
        try await assertOn()

        transport.answers = [.accepted, .lost]
        try turnOff()
        assertOff()
    }

    func testAChangeThatNeverLandedIsUndoneAndWorksOnTheNextTry() async throws {
        let failures: [(ScriptedTransport.Answer, ObsidianError)] = [
            (.lost, .SyncTransport), (.refused, .SyncHttp(status: 403)),
        ]
        for (answer, expected) in failures {
            transport.answers = [answer]
            XCTAssertThrowsError(try turnOn()) { XCTAssertEqual($0 as? ObsidianError, expected) }
            assertOff("\(answer)")
            try turnOn()

            transport.answers = [answer]
            XCTAssertThrowsError(try turnOff()) { XCTAssertEqual($0 as? ObsidianError, expected) }
            try await assertOn("\(answer)")
            try turnOff()
            assertOff("\(answer)")
        }
    }

    func testTheKeyIsKeptWhileTheVaultCannotTellWhetherTheChangeLanded() async throws {
        linked.hidesAfterAFailure = true
        transport.answers = [.accepted, .lost]
        XCTAssertThrowsError(try turnOn())
        linked.unreadable = false
        try await assertOn()

        transport.answers = [.lost]
        XCTAssertThrowsError(try turnOff())
        linked.unreadable = false
        try await assertOn()
    }

    func testALostKeyIsReplacedByTurningDeviceUnlockOffAndOn() async throws {
        try turnOn()
        session.forgetBiometrics()
        XCTAssertThrowsError(try turnOn()) { XCTAssertEqual($0 as? ObsidianError, .AlreadyExists) }

        transport.answers = [.accepted, .lost, .accepted, .lost]
        try turnOff()
        try turnOn()
        try await assertOn()
    }

    func testAnUnlinkedPhoneChangesDeviceUnlockWithoutTheNetwork() async throws {
        session.lock()
        session = try open(ObsidianStore(path: directory.appendingPathComponent("vault.sqlite").path))
        try session.unlock(password: password)

        XCTAssertThrowsError(try session.enrolBiometrics(password: "wrong password"))
        assertOff()
        try turnOn()
        try await assertOn()

        XCTAssertThrowsError(try session.removeBiometrics(password: "wrong password"))
        try await assertOn()
        try turnOff()
        assertOff()
        XCTAssertThrowsError(try session.removeBiometrics(password: "wrong password"))
        XCTAssertEqual(transport.requests, 0)
    }
}
