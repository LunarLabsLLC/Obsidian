import ObsidianVault
import SwiftUI

struct LoginEditorScreen: View {
    let pushed: Bool
    @State private var revealed = false
    @State private var closing: LoginDraft?
    @FocusState private var focus: Field?
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    #if os(macOS)
    @State private var firstField = Field.title
    #endif

    private enum Field {
        case title, username, password, website, notes
    }

    private var draft: LoginDraft {
        model.editing ?? closing ?? LoginDraft(vaultId: "")
    }

    private var editor: Binding<LoginDraft> {
        Binding(
            get: { draft },
            set: { updated in
                guard model.editing?.id == updated.id else { return }
                model.editing = updated
            }
        )
    }

    private var editing: Bool {
        draft.itemId != nil
    }

    private var name: String {
        editing ? "Edit login" : "New login"
    }

    var body: some View {
        page
            .onChange(of: model.editing, initial: true) { _, draft in
                if let draft { closing = draft }
            }
            .alert(
                "Discard your changes?",
                isPresented: Binding(
                    get: { model.departure != nil },
                    set: { if !$0 { model.departure = nil } }
                ),
                presenting: model.departure
            ) { departure in
                Button("Discard changes", role: .destructive) { model.discardDraft(for: departure) }
                Button("Keep editing", role: .cancel) {}
            } message: { departure in
                if let vault = departure.vault {
                    Text("Your changes will be lost when you switch to \(vault).")
                } else {
                    Text("What you typed here has not been saved.")
                }
            }
    }

    @ViewBuilder
    private var page: some View {
        if pushed {
            #if os(iOS)
            form
                .toolbar(.hidden, for: .navigationBar)
                .navigationBarBackButtonHidden(model.draftChanged)
                .navigationDestination(isPresented: Binding(
                    get: { model.generator != nil },
                    set: { if !$0 { model.generator = nil } }
                )) {
                    GeneratorScreen(pushed: true, back: name)
                        .toolbar(.hidden, for: .navigationBar)
                        .background { SwipeBack() }
                }
            #endif
        } else if model.generator != nil {
            GeneratorScreen(pushed: false, back: name)
        } else {
            form
            #if os(macOS)
                .task { focus = firstField }
            #endif
        }
    }

    private var form: some View {
        EditorPage(pushed: pushed, typing: focus != nil) {
            BackLink(title: "Cancel", label: "Cancel", identifier: "cancel-login") { model.leaveEditor() }
        } content: {
            title
                .padding(.bottom, Space.x20)
            row("Username", .username) {
                TextField("", text: editor.username)
                    .keyboard(.email)
            }
            row("Password", .password) {
                SecretInput(label: "Password", text: editor.password, revealed: revealed)
                    .textStyle(revealed ? .secret : .dots)
            } buttons: {
                passwordButtons
            }
            if editing, draft.password.isEmpty {
                Text("Leave this empty to keep the saved password.")
                    .textStyle(.support)
                    .foregroundStyle(palette.textSecondary)
                    .padding(.vertical, Space.x8)
            }
            row("Website", .website) {
                TextField("", text: editor.url)
                    .keyboard(.url)
            }
            row("Notes", .notes, last: true) { notes }
            #if os(iOS)
            if pushed, model.vaults.count > 1 { vaultMenu }
            #endif
        } action: {
            Button {
                let submitted = draft
                Task { await model.save(submitted) }
            } label: {
                BusyLabel(text: editing ? "Save changes" : "Save login", busyText: "Saving", busy: model.savingLogin)
            }
            .buttonStyle(PrimaryButtonStyle.editor(busy: model.savingLogin))
            #if os(macOS)
            .keyboardShortcut(focus == nil || focus == .notes ? nil : KeyboardShortcut.defaultAction)
            #endif
            .disabled(draft.title.trimmingCharacters(in: .whitespaces).isEmpty || model.savingLogin)
            .accessibilityIdentifier("save-login")
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { revealed = false }
        }
    }

    private var title: some View {
        #if os(macOS)
        let caption = TypeStyle.note
        #else
        let caption = TypeStyle.itemPlace
        #endif
        return HStack(spacing: Size.tileGap) {
            ItemTile(title: draft.title, host: Website(draft.url)?.url.host(), size: Size.tileHead)
            VStack(alignment: .leading, spacing: Space.x4) {
                TextField("", text: editor.title, prompt: Text("Title").foregroundStyle(palette.textSecondary))
                    .textFieldStyle(.plain)
                    .textStyle(.itemTitle)
                    .foregroundStyle(palette.textPrimary)
                    .tint(palette.link)
                    .keyboard(.text)
                    .autocorrectionDisabled()
                    .focused($focus, equals: .title)
                    .accessibilityLabel("Title")
                    .accessibilityIdentifier("field-title")
                    .overlay(alignment: .bottom) {
                        if focus == .title { FocusLine() }
                    }
                Text(name)
                    .textStyle(caption)
                    .foregroundStyle(palette.textSecondary)
                    .accessibilityAddTraits(.isHeader)
            }
        }
    }

    @ViewBuilder
    private var passwordButtons: some View {
        Button {
            focus = nil
            revealed = false
            #if os(macOS)
            firstField = .password
            #endif
            model.generatePassword()
        } label: {
            Icon(.actionGenerate)
        }
        .buttonStyle(IconButtonStyle(strong: true))
        .disabled(model.savingLogin)
        .accessibilityLabel("Generate password")
        .accessibilityIdentifier("generate-password")
        .help("Generate password")
        Button {
            revealed.toggle()
        } label: {
            Icon(revealed ? .actionConceal : .actionReveal)
        }
        .buttonStyle(IconButtonStyle(strong: true))
        .accessibilityLabel(revealed ? "Hide password" : "Show password")
        .help(revealed ? "Hide password" : "Show password")
    }

    private var notes: some View {
        #if os(macOS)
        TextEditor(text: editor.note)
            .textStyle(.note)
            .scrollContentBackground(.hidden)
            .frame(minHeight: 96)
            .padding(.horizontal, -5)
        #else
        TextField("", text: editor.note, axis: .vertical)
            .textStyle(.note)
            .keyboard(.text)
        #endif
    }

    private func row(
        _ label: String,
        _ field: Field,
        last: Bool = false,
        @ViewBuilder input: () -> some View
    ) -> some View {
        row(label, field, last: last, input: input, buttons: { EmptyView() })
    }

    private func row(
        _ label: String,
        _ field: Field,
        last: Bool = false,
        @ViewBuilder input: () -> some View,
        @ViewBuilder buttons: () -> some View
    ) -> some View {
        FieldRow(label: label, focused: focus == field, last: last) {
            input()
                .textFieldStyle(.plain)
                .textStyle(.value)
                .foregroundStyle(palette.textPrimary)
                .tint(palette.link)
                .autocorrectionDisabled()
                .focused($focus, equals: field)
                .accessibilityLabel(label)
                .accessibilityIdentifier("field-\(label.lowercased())")
        } buttons: {
            buttons()
        }
        .contentShape(.rect)
        .onTapGesture { focus = field }
    }

    #if os(iOS)
    private var vaultMenu: some View {
        Menu {
            Section("Close editor and switch to") {
                if model.selectedVaultId != nil {
                    switchButton(to: .all)
                }
                ForEach(model.vaults) { vault in
                    if vault.id != model.selectedVaultId {
                        switchButton(to: model.scope(for: vault.id))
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

    private func switchButton(to scope: VaultScope) -> some View {
        Button(scope.name) {
            model.leaveEditor(switchingTo: scope.name) { Task { await model.selectVault(scope.id) } }
        }
    }
    #endif
}
