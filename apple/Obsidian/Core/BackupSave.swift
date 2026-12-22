import SwiftUI
import UniformTypeIdentifiers

enum BackupRefusal: Error, Equatable {
    case noRecoveryKey
    case unconfirmedRecoveryKey
    case recoveryKeyUnconfirmedElsewhere
    case notMade
    case notSaved
}

struct SealedBackup: FileDocument {
    static let readableContentTypes = [UTType(filenameExtension: "obsidian") ?? .data]

    let bytes: Data
    let name: String
    let generation: Int

    init(bytes: Data, generation: Int) {
        self.bytes = bytes
        self.generation = generation
        name = SealedBackup.suggestedName()
    }

    init(configuration _: ReadConfiguration) throws {
        throw CocoaError(.featureUnsupported)
    }

    func fileWrapper(configuration _: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: bytes)
    }

    static func suggestedName(for date: Date = Date(), in timeZone: TimeZone = .current) -> String {
        let day = date.formatted(Date.ISO8601FormatStyle(timeZone: timeZone).year().month().day())
        return "obsidian-backup-\(day).obsidian"
    }
}

struct BackupSave {
    var exporting = false
    private(set) var making = false
    private(set) var file: SealedBackup?
    private(set) var savedName: String?
    private(set) var refusal: BackupRefusal?

    var ready: Bool {
        !making && !exporting && refusal != .unconfirmedRecoveryKey
            && refusal != .recoveryKeyUnconfirmedElsewhere
    }

    mutating func begin() {
        self = BackupSave()
        making = true
    }

    mutating func made(_ result: Result<SealedBackup, BackupRefusal>?) {
        guard making else { return }
        making = false
        switch result {
        case .success(let sealed):
            file = sealed
            exporting = true
        case .failure(let reason):
            refusal = reason
        case nil:
            break
        }
    }

    mutating func exported(_ result: Result<URL, Error>, generation: Int) {
        guard let sealed = file, sealed.generation == generation else { return }
        self = BackupSave()
        switch result {
        case .success(let url):
            savedName = url.lastPathComponent
        case .failure(CocoaError.userCancelled):
            break
        case .failure:
            refusal = .notSaved
        }
    }
}
