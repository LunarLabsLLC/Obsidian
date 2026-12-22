#if os(iOS)
import SwiftUI

struct SearchAdd: View {
    @Binding var query: String
    let focus: FocusState<Bool>.Binding
    let add: () -> Void
    @Environment(\.palette) private var palette

    var body: some View {
        InputBox(focused: focus.wrappedValue) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: Size.icon))
                .foregroundStyle(palette.textTertiary)
                .accessibilityHidden(true)
            TextField("", text: $query, prompt: Text("Search").foregroundStyle(palette.textTertiary))
                .textStyle(.bodyLarge)
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .submitLabel(.search)
                .focused(focus)
                .onSubmit { focus.wrappedValue = false }
                .padding(.leading, Space.x4)
                .accessibilityLabel("Search")
                .accessibilityAddTraits(.isSearchField)
                .accessibilityIdentifier("vault-search")
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Icon(.actionClose)
                }
                .buttonStyle(IconButtonStyle())
                .padding(.vertical, -Space.x4)
                .accessibilityLabel("Clear search")
                .accessibilityIdentifier("clear-search")
            }
            Color.clear.frame(width: Size.cap - Space.x4, height: 0)
        }
        .overlay(alignment: .trailing) {
            Button(action: add) {
                ZStack {
                    Seam().fill(palette.textPrimary)
                    Icon(.actionAdd)
                        .foregroundStyle(palette.surface)
                }
                .frame(width: Size.cap)
                .frame(maxHeight: .infinity)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .clipShape(.rect(bottomTrailingRadius: Radius.field, topTrailingRadius: Radius.field))
            .accessibilityLabel("New login")
            .accessibilityIdentifier("new-login")
        }
        .padding(.horizontal, Space.x16)
        .padding(.vertical, Space.x12)
        .background(palette.surface)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(palette.borderDefault)
                .frame(height: 1)
        }
    }
}
#endif
