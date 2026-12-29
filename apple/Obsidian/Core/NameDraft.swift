import Foundation
import ObsidianVault

struct NameDraft: Equatable {
    enum Subject: Equatable {
        case vault(String), account
    }

    enum Refusal {
        case tooLong, deleted, notSaved
    }

    let subject: Subject
    let savedName: String
    let savedIcon: VaultIcon?
    var name: String {
        didSet {
            if name != oldValue { refusal = nil }
        }
    }
    var icon: VaultIcon?
    var refusal: Refusal?

    init(subject: Subject, name: String, icon: VaultIcon? = nil) {
        self.subject = subject
        savedName = name
        savedIcon = icon
        self.name = name
        self.icon = icon
    }

    private var trimmed: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var empty: Bool { trimmed.isEmpty }

    var title: String { subject == .account ? "Change name" : "Rename vault" }
    var newName: String? { trimmed == savedName ? nil : trimmed }
    var newIcon: VaultIcon? { icon == savedIcon ? nil : icon }
    var changed: Bool { newName != nil || newIcon != nil }
    var removesName: Bool { subject == .account && empty && !savedName.isEmpty }

    var error: String? {
        if refusal == .tooLong { return "This name is too long. Use a shorter one." }
        return empty && subject != .account ? "Give the vault a name." : nil
    }

    var notice: String? {
        switch refusal {
        case .deleted: return "This vault was deleted."
        case .notSaved: return "Obsidian could not finish that. Try again."
        case .tooLong, nil: return nil
        }
    }

    var savable: Bool {
        error == nil && !(subject == .account && empty && savedName.isEmpty)
    }
}
