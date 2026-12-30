import ObsidianVault
import SwiftUI

struct VaultSettingsScreen: View, PrintsNoSecrets {
    #if os(iOS)
    let back: () -> Void
    #endif
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    @State private var requested: Bool?
    @State private var password = ""
    @State private var failure: String?
    @State private var submitting = false
    @State private var opensBackups: Bool?
    #if os(macOS)
    @State private var backup: Backup?

    private enum Backup: String, Identifiable {
        case save, open
        var id: String { rawValue }
    }
    #endif

    private var unlockLabel: String {
        if let biometry = model.biometry {
            return "Unlock with \(biometry.name)"
        }
        return "Biometric unlock"
    }

    private var unlockDetail: String {
        let fallback = "Your master password still unlocks the vault."
        return model.biometry == nil ? "\(fallback) Biometrics are currently unavailable on this device." : fallback
    }

    private var covered: Bool {
        PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase)
    }

    var body: some View {
        page
        #if os(macOS)
        .sheet(item: $backup) { backup in
            NavigationStack {
                Group {
                    switch backup {
                    case .save: BackupScreen()
                    case .open: BackupOpenScreen()
                    }
                }
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { self.backup = nil }
                            .disabled(model.restoring)
                    }
                }
            }
            .frame(minWidth: Size.flowColumnWide, minHeight: 520)
            .interactiveDismissDisabled(model.restoring)
        }
        #endif
        .overlay {
            if covered {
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

    #if os(iOS)
    private var page: some View {
        SettingsPage(
            title: "Settings",
            back: model.scope(for: model.selectedVaultId).name,
            held: submitting || model.restoring,
            close: back
        ) { rows }
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let name = model.accountName {
                AccountRow(name: name)
                    .padding(.top, Space.x8)
                    .padding(.bottom, Space.x32)
                    .accessibilityHidden(covered)
            }
            Button {
                model.changeName()
            } label: {
                SettingRow(glyph: .itemIdentity, title: "Name", detail: model.accountName ?? "") { forward }
            }
            .buttonStyle(.plain)
            .disabled(submitting)
            .accessibilityHidden(covered)
            .accessibilityIdentifier("change-name")
            Hairline()
            NavigationLink {
                AppearanceScreen()
            } label: {
                SettingRow(glyph: .themeSystem, title: "Appearance") { EmptyView() }
            }
            .buttonStyle(.plain)
            .disabled(submitting)
            .accessibilityIdentifier("appearance")
            Hairline()
            if let state = model.syncState {
                syncRow(state, title: "Sync")
                Hairline()
            }
            biometrics
            Hairline()
            NavigationLink {
                BackupScreen()
            } label: {
                SettingRow(glyph: .navBackup, title: "Encrypted backup", detail: Messages.backupScope) { forward }
            }
            .buttonStyle(.plain)
            .disabled(submitting)
            .accessibilityIdentifier("encrypted-backup")
            Hairline()
            NavigationLink {
                BackupOpenScreen()
            } label: {
                SettingRow(glyph: .actionRestore, title: "Open an encrypted backup", detail: restoreDetail) { forward }
            }
            .buttonStyle(.plain)
            .disabled(submitting || opensBackups != true)
            .accessibilityIdentifier("open-encrypted-backup")
            Hairline()
            Button {
                model.lock()
            } label: {
                SettingRow(glyph: .actionLock, title: "Lock vault") { EmptyView() }
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("lock-vault")
        }
        .padding(.top, Space.x24)
    }

    private var forward: some View {
        Icon(.chevronRight, size: Size.iconRow)
            .foregroundStyle(palette.textSecondary)
    }
    #else
    private var page: some View {
        SettingsPage(title: "Settings") { rows }
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: Space.x24 + Space.x4) {
            section("This device") {
                biometrics
                Hairline()
            }
            if model.accountName != nil || model.syncLink != nil {
                section("Account") {
                    if let name = model.accountName {
                        SettingRow(glyph: .itemIdentity, title: "Name", detail: name) { EmptyView() }
                            .accessibilityHidden(covered)
                        Hairline()
                    }
                    if let state = model.syncState, let link = model.syncLink {
                        syncRow(state, title: link.host)
                        Hairline()
                        SettingRow(
                            glyph: .fieldUsername,
                            title: "Account ID",
                            detail: "\(link.groupedAccount)\nNeeded with your master password and your Secret Key to sign in on another device."
                        ) {
                            Button("Copy") { model.copyAccount() }
                                .buttonStyle(QuietKeyStyle())
                                .accessibilityLabel("Copy Account ID")
                                .accessibilityIdentifier("copy-account-id")
                        }
                        .accessibilityHidden(covered)
                        Hairline()
                    }
                }
            }
            section("Backup") {
                SettingRow(glyph: .navBackup, title: "Encrypted backup", detail: Messages.backupScope) {
                    Button("Save…") { backup = .save }
                        .buttonStyle(QuietKeyStyle())
                        .disabled(submitting)
                        .accessibilityLabel("Encrypted backup")
                        .accessibilityIdentifier("encrypted-backup")
                }
                Hairline()
                SettingRow(glyph: .actionRestore, title: "Open an encrypted backup", detail: restoreDetail) {
                    Button("Open…") { backup = .open }
                        .buttonStyle(QuietKeyStyle())
                        .disabled(submitting || opensBackups != true)
                        .accessibilityLabel("Open an encrypted backup")
                        .accessibilityIdentifier("open-encrypted-backup")
                }
            }
        }
        .padding(.top, Space.x32)
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title)
                .textStyle(.sectionTitle)
                .foregroundStyle(palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }
    #endif

    private var restoreDetail: String {
        opensBackups == false ? Messages.restoreLinked : Messages.restoreScope
    }

    @ViewBuilder
    private var biometrics: some View {
        SettingRow(glyph: .stateBiometric, title: unlockLabel, detail: unlockDetail) {
            Toggle(unlockLabel, isOn: Binding(
                get: { model.biometricUnlockConfigured },
                set: { enabled in
                    requested = enabled
                    failure = nil
                }
            ))
            .labelsHidden()
            #if os(iOS)
            .toggleStyle(SwitchStyle())
            #else
            .toggleStyle(.switch)
            .tint(palette.accent)
            #endif
            .disabled(requested != nil || model.changingBiometricUnlock
                || (!model.biometricUnlockConfigured && model.biometry == nil))
            .accessibilityIdentifier("biometric-unlock")
        }

        if requested != nil || failure != nil {
            VStack(alignment: .leading, spacing: Space.x16) {
                if let requested {
                    confirmation(enabled: requested)
                }
                if let failure {
                    FieldError(text: failure)
                }
            }
            .padding(.vertical, Space.x16)
        }
    }

    private func syncRow(_ state: AppModel.SyncState, title: String) -> some View {
        let label: String
        switch state {
        case .ready, .failed: label = "Not synced"
        case .synced: label = "Synced"
        case .maintenance: label = "Maintenance"
        }

        return SettingRow(glyph: .stateSynced, title: title, detail: label) {
            Button(model.syncing ? "Syncing…" : "Sync now") {
                Task { await model.syncNow() }
            }
            #if os(macOS)
            .buttonStyle(QuietKeyStyle())
            #else
            .buttonStyle(TextButtonStyle(inset: Space.x8))
            .fixedSize()
            #endif
            .disabled(model.syncing)
        }
        .accessibilityHidden(covered)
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

    private func clear() {
        requested = nil
        password = ""
        failure = nil
    }
}

struct SettingRow<Control: View>: View {
    let glyph: IconGlyph
    let title: String
    var detail = ""
    @ViewBuilder var control: Control
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize

    private var layout: AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.x8))
            : AnyLayout(HStackLayout(spacing: Space.x12))
    }

    var body: some View {
        #if os(macOS)
        row(gap: Space.x16, lead: Space.x4, titleStyle: .rowTitle, detailStyle: .rowDetail) {
            Icon(glyph)
                .foregroundStyle(palette.textPrimary)
        }
        .padding(.top, Space.x32 + Space.x4)
        .padding(.bottom, Space.x16)
        #else
        row(gap: Space.x12, lead: Space.x8, titleStyle: .settingTitle, detailStyle: .support) {
            Icon(glyph, size: Size.iconRow)
                .foregroundStyle(palette.textSecondary)
                .padding(.leading, Space.x4)
        }
        .padding(.vertical, Space.x12)
        .frame(minHeight: Size.settingsRow - 1)
        #endif
    }

    private func row(
        gap: CGFloat, lead: CGFloat, titleStyle: TypeStyle, detailStyle: TypeStyle,
        @ViewBuilder icon: () -> some View
    ) -> some View {
        layout {
            HStack(spacing: gap) {
                icon()
                VStack(alignment: .leading, spacing: lead) {
                    Text(title)
                        .textStyle(titleStyle)
                        .foregroundStyle(palette.textPrimary)
                    if !detail.isEmpty {
                        Text(detail)
                            .textStyle(detailStyle)
                            .foregroundStyle(palette.textSecondary)
                    }
                }
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            control
        }
        .contentShape(.rect)
    }
}
