import SwiftUI

struct VaultSettingsScreen: View {
    var sheet = false
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    @State private var requested: Bool?
    @State private var password = ""
    @State private var failure: String?
    @State private var submitting = false
    @State private var detent = PresentationDetent.medium
    @State private var opensBackups: Bool?

    private var unlockLabel: String {
        if let biometry = model.biometry {
            return "Unlock with \(biometry.name)"
        }
        return "Biometric unlock"
    }

    var body: some View {
        if sheet {
            NavigationStack {
                content
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done", action: { dismiss() })
                                .disabled(submitting || model.restoring)
                        }
                    }
            }
            #if os(macOS)
            .frame(minWidth: Size.flowColumnWide, minHeight: Size.flowColumn)
            #else
            .presentationDetents([.medium, .large], selection: $detent)
            #endif
            .interactiveDismissDisabled(submitting || model.restoring)
        } else {
            content
        }
    }

    private var content: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.x16) {
                if let state = model.syncState {
                    syncRow(state)
                        .accessibilityHidden(PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase))
                    Divider()
                }

                Toggle(isOn: Binding(
                    get: { model.biometricUnlockConfigured },
                    set: { enabled in
                        requested = enabled
                        failure = nil
                    }
                )) {
                    Text(unlockLabel)
                        .textStyle(.body)
                        .foregroundStyle(palette.textPrimary)
                }
                .tint(palette.accent)
                .disabled(requested != nil || model.changingBiometricUnlock
                    || (!model.biometricUnlockConfigured && model.biometry == nil))
                .accessibilityIdentifier("biometric-unlock")

                Text("Your master password still unlocks the vault.")
                    .textStyle(.bodySmall)
                    .foregroundStyle(palette.textSecondary)

                if model.biometry == nil {
                    Text("Biometrics are currently unavailable on this device.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.textSecondary)
                }

                if let requested {
                    confirmation(enabled: requested)
                }

                if let failure {
                    FieldError(text: failure)
                }

                Divider()

                backup
            }
            .padding(Space.x24)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
        .background(palette.surface)
        .navigationTitle("Settings")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .overlay {
            if PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase) {
                PrivacyCover()
            }
        }
        .task(id: model.generation) { opensBackups = await model.canOpenBackup() }
        .onDisappear(perform: clear)
        .onChange(of: model.generation) { _, _ in clear() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { password = "" }
        }
    }

    private func syncRow(_ state: AppModel.SyncState) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.x16) {
                syncStatus(state)
                Spacer(minLength: 0)
                syncButton.fixedSize(horizontal: true, vertical: false)
            }
            VStack(alignment: .leading, spacing: Space.x4) {
                syncStatus(state)
                syncButton.fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func syncStatus(_ state: AppModel.SyncState) -> some View {
        let label: String
        switch state {
        case .ready, .failed: label = "Not synced"
        case .synced: label = "Synced"
        case .maintenance: label = "Maintenance"
        }

        return VStack(alignment: .leading, spacing: Space.x4) {
            Text("Sync")
                .textStyle(.body)
                .foregroundStyle(palette.textPrimary)
            Text(label)
                .textStyle(.bodySmall)
                .foregroundStyle(palette.textSecondary)
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }

    private var syncButton: some View {
        Button(model.syncing ? "Syncing…" : "Sync now") {
            Task { await model.syncNow() }
        }
        .buttonStyle(TextButtonStyle(inset: Space.x8))
        .disabled(model.syncing)
    }

    private func confirmation(enabled: Bool) -> some View {
        VStack(alignment: .leading, spacing: Space.x12) {
            Text(enabled
                ? "Enter your master password to turn it on."
                : "Enter your master password to turn it off.")
                .textStyle(.body)
                .foregroundStyle(palette.textSecondary)
            VStack(alignment: .leading, spacing: Space.x8) {
                FieldLabel(text: "Master password")
                SecretField(label: "Master password", text: $password, invalid: failure != nil, submit: confirm)
                    .disabled(submitting)
            }
            HStack(spacing: Space.x12) {
                Button("Cancel", action: clear)
                    .buttonStyle(TextButtonStyle())
                    .disabled(submitting)
                    .accessibilityIdentifier("cancel-biometric-unlock")
                Button(action: confirm) {
                    BusyLabel(
                        text: enabled ? "Turn on" : "Turn off",
                        busyText: "Confirming",
                        busy: submitting
                    )
                }
                .buttonStyle(PrimaryButtonStyle(busy: submitting))
                .disabled(password.isEmpty || submitting)
                .accessibilityIdentifier("confirm-biometric-unlock")
            }
        }
    }

    private func confirm() {
        guard let requested, !password.isEmpty, !submitting else { return }
        let typed = password
        let era = model.generation
        password = ""
        failure = nil
        submitting = true
        Task {
            let message = await model.changeBiometricUnlock(enabled: requested, password: typed, era: era)
            submitting = false
            guard era == model.generation else { return }
            guard self.requested == requested else {
                if let message { model.show(message, failure: true) }
                return
            }
            if model.biometricUnlockConfigured == requested {
                clear()
            }
            failure = message
        }
    }

    private var backup: some View {
        VStack(alignment: .leading, spacing: Space.x4) {
            Text("Backup")
                .textStyle(.titleSmall)
                .foregroundStyle(palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            backupRow("Encrypted backup", text: Messages.backupScope, identifier: "encrypted-backup") {
                BackupScreen()
            }
            backupRow(
                "Open an encrypted backup",
                text: opensBackups == false ? Messages.restoreLinked : Messages.restoreScope,
                identifier: "open-encrypted-backup"
            ) {
                BackupOpenScreen()
            }
            .disabled(opensBackups != true)
        }
    }

    private func backupRow(
        _ title: String,
        text: String,
        identifier: String,
        @ViewBuilder destination: () -> some View
    ) -> some View {
        NavigationLink {
            destination()
                .onAppear { detent = .large }
        } label: {
            HStack(spacing: Space.x12) {
                VStack(alignment: .leading, spacing: Space.x2) {
                    Text(title)
                        .textStyle(.body)
                        .foregroundStyle(palette.textPrimary)
                    Text(text)
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.textSecondary)
                }
                .multilineTextAlignment(.leading)
                Spacer(minLength: Space.x8)
                Image(systemName: "chevron.right")
                    .font(.system(size: Size.iconSm))
                    .foregroundStyle(palette.textTertiary)
                    .accessibilityHidden(true)
            }
            .frame(minHeight: Size.row)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(submitting)
        .accessibilityIdentifier(identifier)
    }

    private func clear() {
        requested = nil
        password = ""
        failure = nil
    }
}
