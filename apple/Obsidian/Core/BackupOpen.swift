import Foundation
import ObsidianVault

enum RestoreRefusal: Error, Equatable {
    case unreadable
    case mistypedKey
    case unopened
    case newer
    case vaultLimit
    case linked
    case notOpened
    case notAdded

    var concernsKey: Bool {
        self == .mistypedKey || self == .unopened
    }

    static func of(_ error: Error, otherwise: RestoreRefusal) -> RestoreRefusal {
        switch error {
        case let refusal as RestoreRefusal: return refusal
        case ObsidianError.RecoveryKeyMistyped: return .mistypedKey
        case ObsidianError.BackupUnopened, ObsidianError.BackupPasswordOnly: return .unopened
        case ObsidianError.BackupNewer: return .newer
        case ObsidianError.VaultLimit: return .vaultLimit
        default: return otherwise
        }
    }
}

extension Vault {
    func refuseLinkedRestore() throws {
        let status = try syncStatus()
        guard status.serverUrl == nil, !status.registered else { throw RestoreRefusal.linked }
    }
}

struct PickedBackup: Equatable, Sendable {
    static let limit = 4_096 + 1_025 * 65_552

    let name: String
    let bytes: Data

    var size: String? {
        guard bytes.count <= PickedBackup.limit else { return nil }
        return Int64(bytes.count).formatted(.byteCount(style: .file))
    }

    static func read(_ url: URL, limit: Int = PickedBackup.limit) throws -> PickedBackup {
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        var refused: NSError?
        var read: Result<Data, Error>?
        NSFileCoordinator().coordinate(readingItemAt: url, options: .withoutChanges, error: &refused) { place in
            read = Result { try contents(of: place, limit: limit) }
        }
        if let refused { throw refused }
        guard let read else { throw CocoaError(.fileReadUnknown) }
        return PickedBackup(name: url.lastPathComponent, bytes: try read.get())
    }

    private static func contents(of url: URL, limit: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var bytes = Data()
        while bytes.count <= limit {
            let wanted = min(1 << 20, limit + 1 - bytes.count)
            guard let piece = try handle.read(upToCount: wanted), !piece.isEmpty else { break }
            bytes.append(piece)
        }
        return bytes
    }
}

struct RestoreCounts: Equatable, Sendable {
    struct Place: Equatable, Identifiable, Sendable {
        let id: String
        let name: String
        var added = 0
        var already = 0
    }

    let vaults: Int
    let folders: Int
    let added: Int
    let trashed: Int
    let already: Int
    let places: [Place]

    init(_ summary: RestoreSummary) {
        vaults = Int(summary.vaultsCreated)
        folders = Int(summary.foldersCreated)
        added = Int(summary.added)
        trashed = Int(summary.addedInTrash)
        already = Int(summary.duplicates)
        var places: [Place] = []
        var positions: [String: Int] = [:]
        for item in summary.items {
            let position = positions[item.vaultId] ?? places.count
            if position == places.count {
                positions[item.vaultId] = position
                places.append(Place(id: item.vaultId, name: item.vaultName))
            }
            switch item.outcome {
            case .added: places[position].added += 1
            case .alreadyHere: places[position].already += 1
            }
        }
        self.places = places
    }

    var addsNothing: Bool {
        added == 0 && vaults == 0 && folders == 0
    }
}

struct RestoreReview: Equatable, Sendable {
    let ticket: String
    let saved: Date
    let counts: RestoreCounts

    init(_ preview: RestorePreview) {
        ticket = preview.ticket
        saved = Date(timeIntervalSince1970: TimeInterval(preview.createdUnixSeconds))
        counts = RestoreCounts(preview.summary)
    }
}

enum BackupAddition: Equatable, Sendable {
    case added(RestoreCounts)
    case outdated(RestoreReview)
}

struct BackupOpen: CustomReflectable {
    enum Stage: Equatable {
        case choosing
        case entering
        case review(RestoreReview)
        case added(RestoreCounts)
    }

    var importing = false
    var key = "" {
        didSet {
            if key != oldValue { refusal = nil }
        }
    }
    private(set) var stage = Stage.choosing
    private(set) var file: PickedBackup?
    private(set) var refusal: RestoreRefusal?
    private(set) var recounts = 0
    private(set) var era = -1
    private var request: UUID?

    var customMirror: Mirror { Mirror(self, children: [:]) }

    var busy: Bool {
        request != nil
    }

    var ready: Bool {
        !busy && stage == .entering && RecoveryKeyText.symbols(key).count == RecoveryKeyText.length
    }

    mutating func choose(era: Int) {
        guard !busy else { return }
        key = ""
        refusal = nil
        self.era = era
        importing = true
    }

    mutating func begin() -> UUID {
        let started = UUID()
        request = started
        refusal = nil
        return started
    }

    mutating func beginReading() -> UUID {
        self = BackupOpen()
        return begin()
    }

    mutating func read(_ result: Result<PickedBackup, RestoreRefusal>?, for answered: UUID) {
        guard answered == request else { return }
        self = BackupOpen()
        switch result {
        case .success(let picked):
            file = picked
            stage = .entering
        case .failure(let reason):
            refusal = reason
        case nil:
            break
        }
    }

    mutating func opened(_ result: Result<RestoreReview, RestoreRefusal>?, for answered: UUID) {
        guard answered == request else { return }
        request = nil
        switch result {
        case .success(let review):
            self = BackupOpen()
            stage = .review(review)
        case .failure(let reason):
            refusal = reason
        case nil:
            self = BackupOpen()
        }
    }

    mutating func finished(_ result: Result<BackupAddition, RestoreRefusal>?, for answered: UUID) {
        guard answered == request else { return }
        request = nil
        switch result {
        case .success(.added(let counts)):
            stage = .added(counts)
        case .success(.outdated(let review)):
            stage = .review(review)
            recounts += 1
        case .failure(let reason):
            self = BackupOpen()
            refusal = reason
        case nil:
            self = BackupOpen()
        }
    }
}
