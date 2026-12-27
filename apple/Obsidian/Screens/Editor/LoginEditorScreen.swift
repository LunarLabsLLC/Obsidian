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

    private var savedPassword: String? {
        draft.keepsPassword ? model.revealed["password"] : nil
    }

    private var showsPassword: Bool {
        draft.keepsPassword ? savedPassword != nil : revealed
    }

    private var password: Binding<String> {
        let shown = savedPassword
        return Binding(
            get: { savedPassword ?? draft.passwordField },
            set: { typed in
                editor.wrappedValue.typePassword(typed, over: shown)
                if shown != nil, !draft.keepsPassword { revealed = true }
            }
        )
    }

    private var editing: Bool {
        draft.itemId != nil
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
            #endif
        } else if model.generator != nil {
            GeneratorScreen(pushed: false)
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
                SecretInput(label: "Password", text: password, revealed: showsPassword)
                    .textStyle(showsPassword ? .secret : .dots)
                    .accessibilityValue("Saved", isEnabled: draft.keepsPassword && !showsPassword)
            } buttons: {
                passwordButtons
            }
            if draft.removesPassword {
                Text("Saving removes the saved password.")
                    .textStyle(.support)
                    .foregroundStyle(palette.textSecondary)
                    .padding(.vertical, Space.x8)
            }
            row("Website", .website) {
                TextField("", text: editor.url)
                    .keyboard(.url)
            }
            row("Notes", .notes, last: true) { notes }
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
            if phase != .active {
                revealed = false
                model.conceal()
            }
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
                Text(draft.heading)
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
            if draft.keepsPassword {
                revealed = false
                Task { await model.toggleSavedPassword() }
            } else {
                revealed.toggle()
            }
        } label: {
            Icon(showsPassword ? .actionConceal : .actionReveal)
        }
        .buttonStyle(IconButtonStyle(strong: true))
        .accessibilityLabel(showsPassword ? "Hide password" : "Show password")
        .help(showsPassword ? "Hide password" : "Show password")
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
}
