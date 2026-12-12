import SwiftUI

struct LoginEditorScreen: View {
    @State private var draft: LoginDraft
    @State private var askingToDiscard = false
    private let original: LoginDraft
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    init(draft: LoginDraft) {
        _draft = State(initialValue: draft)
        original = draft
    }

    private var editing: Bool {
        draft.itemId != nil
    }

    private var changed: Bool {
        draft != original
    }

    private func leave() {
        if changed {
            askingToDiscard = true
        } else {
            close()
        }
    }

    private func close() {
        model.editing = nil
        model.failure = nil
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.x16) {
                    field("Title", text: $draft.title, identifier: "title")
                    field("Username", text: $draft.username, identifier: "username", keyboard: .email)
                    VStack(alignment: .leading, spacing: Space.x4) {
                        FieldLabel(text: "Password")
                        SecretField(label: "Password", text: $draft.password)
                        if !draft.password.isEmpty {
                            Text(Messages.strength(model.strength(of: draft.password)))
                                .textStyle(.label)
                                .foregroundStyle(palette.textSecondary)
                        } else if editing {
                            Text("Leave this empty to keep the saved password.")
                                .textStyle(.bodySmall)
                                .foregroundStyle(palette.textSecondary)
                        }
                    }
                    field("Website", text: $draft.url, identifier: "website", keyboard: .url)
                    VStack(alignment: .leading, spacing: Space.x4) {
                        FieldLabel(text: "Note")
                        TextEditor(text: $draft.note)
                            .textStyle(.bodyLarge)
                            .frame(minHeight: 96)
                            .scrollContentBackground(.hidden)
                            .padding(Space.x8)
                            .background(palette.inset, in: .rect(cornerRadius: Radius.md))
                            .overlay {
                                RoundedRectangle(cornerRadius: Radius.md)
                                    .stroke(palette.borderStrong, lineWidth: 1)
                            }
                            .accessibilityLabel("Note")
                    }
                    if editing {
                        Banner(text: "Saving keeps the earlier version in this item’s history.")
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
            .alert("Discard this login?", isPresented: $askingToDiscard) {
                Button("Discard changes", role: .destructive) { close() }
                Button("Keep editing", role: .cancel) {}
            } message: {
                Text("What you typed here is not saved yet.")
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
                        Task { await model.save(draft) }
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

    private func field(
        _ label: String,
        text: Binding<String>,
        identifier: String,
        keyboard: PlainField.FieldKeyboard = .text
    ) -> some View {
        VStack(alignment: .leading, spacing: Space.x4) {
            FieldLabel(text: label)
            PlainField(label: label, text: text, keyboard: keyboard)
                .accessibilityIdentifier("field-\(identifier)")
        }
    }
}
