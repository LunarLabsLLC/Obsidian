import SwiftUI

struct SearchAdd: View {
    @Binding var query: String
    let focus: FocusState<Bool>.Binding
    let prompt: String
    let add: () -> Void
    @Environment(\.palette) private var palette

    var body: some View {
        InputBox(focused: focus.wrappedValue, filled: true) {
            Icon(.actionSearch)
                .foregroundStyle(palette.textSecondary)
            field
                .padding(.leading, Space.x8)
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Icon(.actionClose)
                }
                .buttonStyle(IconButtonStyle())
                .padding(.vertical, -Space.x8)
                .accessibilityLabel("Clear search")
                .accessibilityIdentifier("clear-search")
            }
            #if os(macOS)
            if query.isEmpty, !focus.wrappedValue { shortcutHint }
            #endif
            Color.clear.frame(width: Size.searchCap - Space.x4, height: 0)
        }
        .overlay(alignment: .trailing) {
            Button(action: add) {
                ZStack {
                    Seam().fill(palette.textPrimary)
                    Icon(.actionAdd)
                        .foregroundStyle(palette.surface)
                        .offset(x: Space.x2)
                }
                .frame(width: Size.searchCap)
                .frame(maxHeight: .infinity)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .clipShape(.rect(bottomTrailingRadius: Radius.search, topTrailingRadius: Radius.search))
            .accessibilityLabel("New login")
            .accessibilityIdentifier("new-login")
        }
    }

    private var field: some View {
        TextField("", text: $query, prompt: Text(prompt).foregroundStyle(palette.textSecondary))
            #if os(iOS)
            .textStyle(.bodyLarge)
            .textInputAutocapitalization(.never)
            .submitLabel(.search)
            #else
            .textStyle(.quietAction)
            .fontWeight(.regular)
            #endif
            .textFieldStyle(.plain)
            .autocorrectionDisabled()
            .focused(focus)
            .onSubmit { focus.wrappedValue = false }
            .accessibilityLabel("Search")
            .accessibilityAddTraits(.isSearchField)
            .accessibilityIdentifier("vault-search")
    }

    #if os(macOS)
    private var shortcutHint: some View {
        Text("/")
            .textStyle(.windowTitle)
            .foregroundStyle(palette.textSecondary)
            .frame(width: Space.x24, height: Space.x24)
            .background(palette.surface, in: .rect(cornerRadius: Radius.md))
            .overlay {
                RoundedRectangle(cornerRadius: Radius.md)
                    .strokeBorder(palette.borderDefault, lineWidth: 1)
            }
            .padding(.trailing, Space.x8)
            .accessibilityHidden(true)
    }
    #endif
}
