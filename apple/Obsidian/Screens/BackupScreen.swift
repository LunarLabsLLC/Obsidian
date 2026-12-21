import SwiftUI

struct BackupScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @State private var save = BackupSave()

    var body: some View {
        BackupFlow(error: save.refusal.map(Messages.backupRefused), busy: save.making) {
            if let name = save.savedName {
                saved(name)
            } else {
                explanation
            }
        } actions: {
            actions
        }
        .fileExporter(
            isPresented: $save.exporting,
            document: save.file,
            defaultFilename: save.file?.name,
            onCompletion: { save.exported($0, generation: model.generation) },
            onCancellation: { save = BackupSave() }
        )
        .onChange(of: model.generation) { _, _ in save = BackupSave() }
    }

    @ViewBuilder
    private var explanation: some View {
        FlowHeading(
            title: "Save an encrypted backup",
            text: Messages.backupScope,
            takesFocus: true,
            alignment: .leading
        )
        HStack(alignment: .firstTextBaseline, spacing: Space.x8) {
            Image(systemName: "exclamationmark.triangle")
                .font(.system(size: Size.iconError, weight: .medium))
                .foregroundStyle(palette.warning)
                .accessibilityHidden(true)
            BackupDetail("Anyone with this file and its Recovery Key can read it. Keep them in different places.")
        }
        BackupExclusions()
        BackupDetail("Your current Recovery Key opens this file. If your key changes, keep the old one for this backup.")
        BackupDetail("This copy won’t update itself. Items you permanently delete later stay in this file.")
        if let refusal = save.refusal {
            FieldError(text: Messages.backupRefused(refusal))
                .accessibilityIdentifier("backup-error")
        }
    }

    @ViewBuilder
    private func saved(_ name: String) -> some View {
        FlowHeading(
            title: "Backup saved",
            text: "Keep a copy somewhere you can reach if you lose this device.",
            takesFocus: true,
            alignment: .leading
        )
        Text(name)
            .textStyle(.secret)
            .foregroundStyle(palette.textPrimary)
            .accessibilityIdentifier("backup-name")
        BackupExclusions()
    }

    @ViewBuilder
    private var actions: some View {
        if save.savedName != nil {
            Button("Done", action: { dismiss() })
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("backup-done")
        } else {
            if save.refusal != .noRecoveryKey {
                Button(action: start) {
                    BusyLabel(
                        text: save.refusal == .notSaved ? "Choose another location" : "Save backup",
                        busyText: "Making backup…",
                        busy: save.making
                    )
                }
                .buttonStyle(PrimaryButtonStyle(busy: save.making))
                .disabled(!save.ready)
                .accessibilityIdentifier("save-backup")
            }
            Button("Cancel", action: { dismiss() })
                .buttonStyle(TextButtonStyle())
                .keyboardShortcut(.cancelAction)
                .accessibilityIdentifier("cancel-backup")
        }
    }

    private func start() {
        guard save.ready else { return }
        save.begin()
        Task {
            let result = await model.makeBackup()
            save.made(result)
        }
    }
}

struct BackupFlow<Content: View, Actions: View>: View {
    let error: String?
    let busy: Bool
    @ViewBuilder var content: Content
    @ViewBuilder var actions: Actions
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    @State private var slow = false

    var body: some View {
        FlowScroll(error: error) {
            VStack(alignment: .leading, spacing: Space.x20) {
                content
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom) {
            ActionBar {
                if slow {
                    Text(Messages.backupStillWorking)
                        .textStyle(.support)
                        .foregroundStyle(palette.textSecondary)
                        .task { await announce(Messages.backupStillWorking) }
                }
                actions
            }
        }
        .background(palette.surface)
        .navigationTitle("Backup")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .overlay {
            if PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase) {
                PrivacyCover()
            }
        }
        .task(id: busy) {
            slow = false
            guard busy else { return }
            try? await Task.sleep(for: .seconds(8))
            slow = !Task.isCancelled
        }
    }
}

struct BackupExclusions: View {
    var body: some View {
        VStack(alignment: .leading, spacing: Space.x4) {
            BackupDetail("Not in it: shared vaults and files attached to items.")
                .fontWeight(.semibold)
            BackupDetail("Shares, organizations and emergency access won’t come back.")
        }
    }
}

struct BackupDetail: View {
    private let text: String
    @Environment(\.palette) private var palette

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .textStyle(.body)
            .foregroundStyle(palette.textPrimary)
    }
}
