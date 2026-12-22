import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class BackupSaveTests: XCTestCase {
    private let sealedBytes = Data("synthetic sealed backup".utf8)
    private let destination = URL(fileURLWithPath: "/synthetic/folder/renamed.obsidian")

    private func unlocked(_ fake: FakeVault) async -> AppModel {
        fake.backup = sealedBytes
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    private func exporting(_ model: AppModel) async -> BackupSave {
        var save = BackupSave()
        save.begin()
        let made = await model.makeBackup()
        save.made(made)
        return save
    }

    private func refusal(_ result: Result<SealedBackup, BackupRefusal>?) -> BackupRefusal? {
        guard case .failure(let refusal) = result else { return nil }
        return refusal
    }

    func testTheSuggestedNameHoldsOnlyTheLocalDate() throws {
        let instant = Date(timeIntervalSince1970: 1_798_761_599)
        let utc = try XCTUnwrap(TimeZone(identifier: "UTC"))
        let auckland = try XCTUnwrap(TimeZone(identifier: "Pacific/Auckland"))

        XCTAssertEqual(SealedBackup.suggestedName(for: instant, in: utc), "obsidian-backup-2026-12-31.obsidian")
        XCTAssertEqual(SealedBackup.suggestedName(for: instant, in: auckland), "obsidian-backup-2027-01-01.obsidian")
    }

    func testOnlyTheSealedBytesReachTheExporterAndNothingIsSavedYet() async {
        let model = await unlocked(FakeVault(created: true))

        let save = await exporting(model)

        XCTAssertTrue(save.exporting)
        XCTAssertEqual(save.file?.bytes, sealedBytes)
        XCTAssertEqual(save.file?.name.hasPrefix("obsidian-backup-"), true)
        XCTAssertNil(save.savedName)
    }

    func testSuccessNeedsACompletedWriteAndShowsOnlyTheBasename() async {
        let model = await unlocked(FakeVault(created: true))
        var save = await exporting(model)

        save.exporting = false
        XCTAssertNil(save.savedName, "closing the dialog counted as a save")
        save.exported(.success(destination), generation: model.generation)

        XCTAssertEqual(save.savedName, "renamed.obsidian")
        XCTAssertNil(save.file)
        XCTAssertNil(save.refusal)
    }

    func testAFailedWriteIsReportedAndACancelledOneIsSilent() async {
        let model = await unlocked(FakeVault(created: true))
        var failed = await exporting(model)
        failed.exported(.failure(CocoaError(.fileWriteNoPermission)), generation: model.generation)
        XCTAssertEqual(failed.refusal, .notSaved)
        XCTAssertNil(failed.savedName)
        XCTAssertNil(failed.file)

        var cancelled = await exporting(model)
        cancelled.exported(.failure(CocoaError(.userCancelled)), generation: model.generation)
        XCTAssertNil(cancelled.refusal)
        XCTAssertNil(cancelled.savedName)
        XCTAssertNil(cancelled.file)
    }

    func testAResultFromBeforeALockNeverShowsInTheNextSession() async {
        let model = await unlocked(FakeVault(created: true))
        var save = await exporting(model)
        model.lock()
        await model.unlock(password: "long master password")
        XCTAssertEqual(model.phase, .open)

        save.exported(.success(destination), generation: model.generation)

        XCTAssertNil(save.savedName)
    }

    func testALockWhileTheBackupIsMadeOffersNoFile() async {
        let fake = FakeVault(created: true)
        let model = await unlocked(fake)
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.lock() }
            }
        }

        let save = await exporting(model)

        XCTAssertFalse(save.exporting)
        XCTAssertNil(save.file)
        XCTAssertNil(save.refusal)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
    }

    func testAResetWhileTheBackupIsMadeOffersNoFile() async {
        let model = await unlocked(FakeVault(created: true))
        let made = await model.makeBackup()
        var save = BackupSave()

        save.made(made)

        XCTAssertFalse(save.exporting)
        XCTAssertNil(save.file)
    }

    func testRefusalsNameTheKeyOnlyWhenTheCoreDoes() async {
        let fake = FakeVault(created: true)
        let model = await unlocked(fake)

        fake.failure = .NoRecoveryKey
        let withoutKey = await model.makeBackup()
        XCTAssertEqual(refusal(withoutKey), .noRecoveryKey)

        fake.failure = .NotAllowed
        let notAllowed = await model.makeBackup()
        XCTAssertEqual(refusal(notAllowed), .notMade)

        fake.failure = .RecoveryKeyUnconfirmedElsewhere
        let replacedOnPeer = await exporting(model)
        XCTAssertEqual(replacedOnPeer.refusal, .recoveryKeyUnconfirmedElsewhere)
        XCTAssertFalse(replacedOnPeer.ready)
        XCTAssertFalse(replacedOnPeer.exporting)

        fake.failure = nil
        fake.pending = FakeVault.recoveryKey
        let save = await exporting(model)
        XCTAssertEqual(save.refusal, .unconfirmedRecoveryKey)
        XCTAssertFalse(save.ready)
        XCTAssertFalse(save.exporting)
    }
}
