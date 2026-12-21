import Foundation
import ObsidianVault
import XCTest

private final class RefusingTransport: SyncTransport, @unchecked Sendable {
    func send(request: SyncRequest) throws -> SyncResponse {
        XCTFail("an unlinked vault called the transport")
        throw SyncTransportError.Failed
    }
}

final class VaultSessionBackupTests: XCTestCase {
    private let password = "long master password"
    private var directory: URL!
    private var source: VaultSession!
    private var target: VaultSession!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("obsidian-backup-tests-\(UUID().uuidString)", isDirectory: true)
        source = try session("source")
        target = try session("target")
    }

    override func tearDown() {
        source?.lock()
        target?.lock()
        source = nil
        target = nil
        if let directory {
            try? FileManager.default.removeItem(at: directory)
        }
        super.tearDown()
    }

    private func session(_ name: String) throws -> VaultSession {
        try VaultSession(
            directory: directory.appendingPathComponent(name, isDirectory: true),
            service: "gg.scala.obsidian.test.\(UUID().uuidString)",
            transport: RefusingTransport()
        )
    }

    private func create(_ session: VaultSession) throws -> Data {
        let recoveryKey = try session.create(password: password)
        try session.confirmRecoveryKey()
        return Data(recoveryKey.utf8)
    }

    private func saveLogin(_ title: String, in session: VaultSession) throws {
        try session.saveLogin(
            LoginInput(
                vaultId: try session.personalVaultId(),
                itemId: nil,
                title: title,
                username: "mara",
                password: Data("synthetic password".utf8),
                website: "",
                note: ""
            )
        )
    }

    private func sealedBackup() throws -> (file: Data, recoveryKey: Data) {
        let recoveryKey = try create(source)
        try saveLogin("Example Mail", in: source)
        return (try source.createBackup(), recoveryKey)
    }

    private func assertRefused<T>(
        _ expected: ObsidianError,
        line: UInt = #line,
        _ run: () throws -> T
    ) {
        XCTAssertThrowsError(try run(), line: line) { error in
            XCTAssertEqual(error as? ObsidianError, expected, line: line)
        }
    }

    func testABackupNeedsAConfirmedRecoveryKeyAndAnOpenVault() throws {
        _ = try source.create(password: password)
        assertRefused(.NotAllowed) { try source.createBackup() }
        try source.confirmRecoveryKey()
        XCTAssertFalse(try source.createBackup().isEmpty)
        source.lock()
        assertRefused(.Locked) { try source.createBackup() }
    }

    func testARestoreOpensWithTheOldKeyAndAddsItsItemsOnce() throws {
        let backup = try sealedBackup()
        let ownKey = try create(target)
        assertRefused(.BackupUnopened) {
            try target.previewRestore(file: backup.file, recoveryKey: ownKey)
        }

        let preview = try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        XCTAssertEqual(preview.summary.added, 1)
        XCTAssertFalse(preview.addsVaultsToServer)
        XCTAssertTrue(try target.items().isEmpty)
        assertRefused(.NoPendingRestore) { try target.applyRestore(ticket: "stale") }

        XCTAssertEqual(try target.applyRestore(ticket: preview.ticket), preview.summary)
        XCTAssertEqual(try target.items().map(\.title), ["Example Mail"])
        assertRefused(.NoPendingRestore) { try target.applyRestore(ticket: preview.ticket) }

        let again = try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        XCTAssertEqual(again.summary.added, 0)
        XCTAssertEqual(again.summary.duplicates, 1)
        target.lock()
        try target.unlock(recoveryKey: ownKey)
    }

    func testAChangedVaultIsRecountedBeforeItIsRestored() throws {
        let backup = try sealedBackup()
        _ = try create(target)
        let preview = try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        try saveLogin("Changed since", in: target)

        assertRefused(.RestoreOutdated) { try target.applyRestore(ticket: preview.ticket) }
        assertRefused(.RestoreOutdated) { try target.applyRestore(ticket: preview.ticket) }
        assertRefused(.NoPendingRestore) { try target.recountRestore(ticket: "stale") }
        let recounted = try target.recountRestore(ticket: preview.ticket)
        XCTAssertEqual(recounted.ticket, preview.ticket)
        XCTAssertEqual(try target.applyRestore(ticket: recounted.ticket).added, 1)
        XCTAssertEqual(try target.items().count, 2)
    }

    func testCancellingOrLockingDropsTheOpenedBackup() throws {
        let backup = try sealedBackup()
        _ = try create(target)
        let cancelled = try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        try target.cancelRestore()
        assertRefused(.NoPendingRestore) { try target.recountRestore(ticket: cancelled.ticket) }

        let locked = try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        target.lock()
        assertRefused(.Locked) { try target.applyRestore(ticket: locked.ticket) }
        assertRefused(.Locked) { try target.cancelRestore() }
        assertRefused(.Locked) {
            try target.previewRestore(file: backup.file, recoveryKey: backup.recoveryKey)
        }
        try target.unlock(password: password)
        assertRefused(.NoPendingRestore) { try target.applyRestore(ticket: locked.ticket) }
        XCTAssertTrue(try target.items().isEmpty)
    }
}
