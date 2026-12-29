import SwiftUI
import UniformTypeIdentifiers

struct BackupOpenScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @State private var open = BackupOpen()
    @State private var keyFocused = false

    var body: some View {
        BackupFlow(error: open.refusal.map(Messages.restoreRefused), busy: open.busy) {
            switch open.stage {
            case .choosing, .entering: source
            case .review(let review): reviewing(review)
            case .added(let counts): added(counts)
            }
        } actions: {
            actions
        }
        .navigationBarBackButtonHidden(model.restoring)
        .fileImporter(isPresented: $open.importing, allowedContentTypes: [.data], onCompletion: read)
        .onChange(of: open.refusal) { _, refusal in
            if refusal?.concernsKey == true { keyFocused = true }
        }
        .onChange(of: model.generation) { _, _ in open = BackupOpen() }
        .onDisappear {
            open = BackupOpen()
            model.dropRestore()
        }
    }

    @ViewBuilder
    private var source: some View {
        FlowHeading(
            title: "Open an encrypted backup",
            text: "Use the backup file and the Recovery Key you had when you saved it.",
            takesFocus: true,
            alignment: .leading
        )
        if let file = open.file {
            HStack(spacing: Space.x12) {
                VStack(alignment: .leading, spacing: Space.x2) {
                    Text(file.name)
                        .textStyle(.fileName)
                        .foregroundStyle(palette.textPrimary)
                        .accessibilityIdentifier("backup-name")
                    if let size = file.size {
                        Text(size)
                            .textStyle(.bodySmall)
                            .foregroundStyle(palette.textSecondary)
                    }
                }
                Spacer(minLength: Space.x8)
                Button("Change", action: choose)
                    .buttonStyle(TextButtonStyle())
                    .fixedSize()
                    .disabled(open.busy)
                    .accessibilityIdentifier("change-backup-file")
            }
            RecoveryKeyField(
                text: $open.key,
                focused: $keyFocused,
                error: open.refusal.flatMap { $0.concernsKey ? Messages.restoreRefused($0) : nil },
                submit: openBackup
            )
            .disabled(open.busy)
            .task { keyFocused = true }
            BackupDetail("Use the key from the old kit, even if you just saved a new one.")
        }
        if let refusal = open.refusal, !refusal.concernsKey {
            FieldError(text: Messages.restoreRefused(refusal))
                .accessibilityIdentifier("restore-error")
        }
        BackupExclusions()
    }

    @ViewBuilder
    private func reviewing(_ review: RestoreReview) -> some View {
        let counts = review.counts
        FlowHeading(
            title: Messages.restoreTitle(counts, recounted: open.recounts > 0),
            text: "Saved \(review.saved.formatted(date: .long, time: .omitted)) · This device only",
            takesFocus: true,
            alignment: .leading
        )
        .id(open.recounts)
        if counts.addsNothing {
            if counts.already > 0 { BackupDetail(Messages.restoreAlreadyHere(counts)) }
        } else {
            places(counts)
            let details = Messages.restoreDetails(counts)
            if !details.isEmpty { BackupDetail(details) }
            BackupDetail(
                "Your personal items go into Personal. Other vaults stay separate. Nothing here is removed or overwritten."
            )
            BackupDetail("Items you deleted after saving this backup can come back. Items in Trash stay in Trash.")
        }
        BackupExclusions()
    }

    @ViewBuilder
    private func places(_ counts: RestoreCounts) -> some View {
        if !counts.places.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(counts.places) { place in
                    row(place.name, added: place.added, already: place.already)
                }
                if counts.places.count > 1 {
                    row("Total", added: counts.added, already: counts.already, weight: .semibold)
                }
            }
        }
    }

    private func row(_ name: String, added: Int, already: Int, weight: Font.Weight? = nil) -> some View {
        VStack(alignment: .leading, spacing: Space.x2) {
            Text(name)
                .textStyle(.body, weight: weight)
                .foregroundStyle(palette.textPrimary)
            Text("\(added.formatted()) to add · \(already.formatted()) already here")
                .textStyle(.bodySmall, weight: weight)
                .monospacedDigit()
                .foregroundStyle(palette.textSecondary)
        }
        .padding(.vertical, Space.x8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(palette.borderSubtle)
                .frame(height: 1)
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func added(_ counts: RestoreCounts) -> some View {
        FlowHeading(
            title: counts.addsNothing ? "Nothing left to add" : "\(Messages.restoreHeadline(counts)) added",
            text: counts.already == 0
                ? "Your existing items stayed as they were."
                : "\(Messages.count(counts.already, "item")) \(counts.already == 1 ? "was" : "were") already here.",
            takesFocus: true,
            alignment: .leading
        )
        let created = Messages.restoreCreates(counts)
        if !created.isEmpty { BackupDetail(created.joined(separator: " · ")) }
        if counts.trashed > 0 {
            BackupDetail(
                "\(counts.trashed.formatted()) of the added items \(counts.trashed == 1 ? "is" : "are") in Trash. This app doesn’t show Trash yet."
            )
        }
        BackupDetail("Items may still list attached files. The files aren’t in this backup.")
        BackupDetail("Shares, organizations and emergency access of the old account did not come back.")
        BackupExclusions()
    }

    @ViewBuilder
    private var actions: some View {
        switch open.stage {
        case .choosing:
            primary("Choose a file", busyText: "Reading file…", identifier: "choose-backup-file", action: choose)
                .disabled(open.busy)
            cancel
        case .entering:
            primary("Open backup", busyText: "Opening backup…", identifier: "open-backup", action: openBackup)
                .disabled(!open.ready)
            cancel
        case .review(let review) where !review.counts.addsNothing:
            primary(
                "Add \(Messages.restoreHeadline(review.counts))",
                busyText: "Adding items…",
                identifier: "add-backup"
            ) {
                add(review)
            }
            .disabled(open.busy)
            cancel
                .disabled(open.busy)
        case .review, .added:
            Button("Done", action: { dismiss() })
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("restore-done")
        }
    }

    private func primary(
        _ text: String,
        busyText: String,
        identifier: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            BusyLabel(text: text, busyText: busyText, busy: open.busy)
        }
        .buttonStyle(PrimaryButtonStyle(busy: open.busy))
        .accessibilityIdentifier(identifier)
    }

    private var cancel: some View {
        Button("Cancel", action: { dismiss() })
            .buttonStyle(TextButtonStyle())
            .keyboardShortcut(.cancelAction)
            .accessibilityIdentifier("cancel-restore")
    }

    private func choose() {
        keyFocused = false
        open.choose(era: model.generation)
    }

    private func read(_ result: Result<URL, Error>) {
        let era = open.era
        guard era == model.generation, !open.busy else { return }
        if case .failure(CocoaError.userCancelled) = result { return }
        let request = open.beginReading()
        Task {
            switch result {
            case .success(let url):
                let picked = await model.readBackup(url, era: era)
                open.read(picked, for: request)
            case .failure:
                open.read(.failure(.unreadable), for: request)
            }
        }
    }

    private func openBackup() {
        guard open.ready, let file = open.file else { return }
        let key = RecoveryKeyText.symbols(open.key)
        let request = open.begin()
        Task {
            let review = await model.openBackup(file.bytes, recoveryKey: key)
            open.opened(review, for: request)
        }
    }

    private func add(_ review: RestoreReview) {
        guard !open.busy, !model.restoring else { return }
        let request = open.begin()
        Task {
            let result = await model.addBackup(ticket: review.ticket)
            open.finished(result, for: request)
        }
    }
}
