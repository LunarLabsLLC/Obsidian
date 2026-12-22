import ObsidianVault
import SwiftUI

struct LoginEditorScreen: View {
    @State private var original: LoginDraft
    @State private var askingToDiscard = false
    @State private var switchTo: VaultScope?
    @FocusState private var noteFocused: Bool
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    init(draft: LoginDraft) {
        _original = State(initialValue: draft)
    }

    private var draft: LoginDraft {
        guard let draft = model.editing, draft.id == original.id else { return original }
        return draft
    }

    private var editor: Binding<LoginDraft> {
        Binding(
            get: { draft },
            set: { updated in
                guard model.editing?.id == original.id else { return }
                model.editing = updated
            }
        )
    }

    private var editing: Bool {
        draft.itemId != nil
    }

    private var changed: Bool {
        draft != original
    }

    private func leave(for scope: VaultScope? = nil) {
        if changed {
            switchTo = scope
            askingToDiscard = true
        } else {
            close(for: scope)
        }
    }

    private func close(for scope: VaultScope?) {
        guard model.editing?.id == original.id else { return }
        if let scope {
            Task {
                guard model.editing?.id == original.id else { return }
                await model.selectVault(scope.id, discardDraft: true)
            }
        } else {
            model.editing = nil
            model.failure = nil
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.x16) {
                    if model.vaults.count > 1 {
                        vaultMenu
                    }
                    field("Title", text: editor.title, identifier: "title")
                    field("Username", text: editor.username, identifier: "username", keyboard: .email)
                    VStack(alignment: .leading, spacing: Space.x8) {
                        StrengthLabel(
                            text: "Password",
                            strength: draft.password.isEmpty ? nil : model.strength(of: draft.password)
                        )
                        SecretField(label: "Password", text: editor.password)
                        if editing, draft.password.isEmpty {
                            Text("Leave this empty to keep the saved password.")
                                .textStyle(.support)
                                .foregroundStyle(palette.textSecondary)
                        }
                    }
                    field("Website", text: editor.url, identifier: "website", keyboard: .url)
                    VStack(alignment: .leading, spacing: Space.x8) {
                        FieldLabel(text: "Note")
                        InputBox(focused: noteFocused) {
                            TextEditor(text: editor.note)
                                .textStyle(.bodyLarge)
                                .frame(minHeight: 96)
                                .scrollContentBackground(.hidden)
                                .focused($noteFocused)
                                .accessibilityLabel("Note")
                        }
                    }
                    if let failure = model.failure {
                        Banner(text: failure, failure: true) { model.failure = nil }
                    }
                }
                .padding(Space.x20)
                .frame(maxWidth: Size.flowColumnWide)
                .frame(maxWidth: .infinity)
            }
            .background(palette.surface)
            .alert("Discard your changes?", isPresented: $askingToDiscard) {
                Button("Discard changes", role: .destructive) { close(for: switchTo) }
                Button("Keep editing", role: .cancel) { switchTo = nil }
            } message: {
                if let switchTo {
                    Text("Your changes will be lost when you switch to \(switchTo.name).")
                } else {
                    Text("What you typed here has not been saved.")
                }
            }
            .navigationTitle(editing ? "Edit login" : "New login")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { leave() }
                        .accessibilityIdentifier("cancel-login")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let submitted = draft
                        Task { await model.save(submitted) }
                    }
                    .disabled(draft.title.trimmingCharacters(in: .whitespaces).isEmpty || model.busy)
                    .accessibilityIdentifier("save-login")
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 540)
        #endif
        .interactiveDismissDisabled(changed)
    }

    private var vaultMenu: some View {
        Menu {
            Section("Close editor and switch to") {
                if model.selectedVaultId != nil {
                    Button(VaultScope.all.name) { leave(for: .all) }
                }
                ForEach(model.vaults) { vault in
                    if vault.id != model.selectedVaultId {
                        Button(vault.name) { leave(for: model.scope(for: vault.id)) }
                    }
                }
            }
        } label: {
            Label(model.scope(for: draft.vaultId).name, systemImage: "sidebar.leading")
                .textStyle(.fieldLabel)
                .frame(minHeight: Size.touch)
        }
        .disabled(model.busy)
        .accessibilityHint("Close the editor and switch vaults")
        .accessibilityIdentifier("editor-switch-vault")
    }

    private func field(
        _ label: String,
        text: Binding<String>,
        identifier: String,
        keyboard: PlainField.FieldKeyboard = .text
    ) -> some View {
        VStack(alignment: .leading, spacing: Space.x8) {
            FieldLabel(text: label)
            PlainField(label: label, text: text, keyboard: keyboard)
                .accessibilityIdentifier("field-\(identifier)")
        }
    }
}
