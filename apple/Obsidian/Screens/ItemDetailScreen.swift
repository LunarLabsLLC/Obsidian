import ObsidianVault
import SwiftUI

struct ItemDetailScreen: View {
    let detail: ItemView
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: Space.x16) {
                    ItemTile(item: detail.summary, size: Size.tileHead)
                    VStack(alignment: .leading, spacing: Space.x4) {
                        Text(detail.summary.title)
                            .textStyle(.heading)
                            .foregroundStyle(palette.textPrimary)
                            .accessibilityAddTraits(.isHeader)
                        Text("\(model.scope(for: detail.summary.vaultId).name) · Login")
                            .textStyle(.bodySmall)
                            .foregroundStyle(palette.textSecondary)
                    }
                    Spacer(minLength: Space.x8)
                }
                .padding(.vertical, Space.x16)

                ForEach(detail.fields, id: \.name) { field in
                    ValueRow(
                        label: Messages.label(for: field.name),
                        value: field.value ?? "",
                        concealed: field.concealed,
                        revealed: model.revealed[field.name],
                        onReveal: field.concealed ? {
                            Task { await model.toggleReveal(field: field.name, of: detail.summary) }
                        } : nil,
                        onCopy: field.name == detail.password?.name ? nil : { copy(field) }
                    )
                }

                Text("Changed \(Recency.changed(detail.summary.updatedUnixSeconds))")
                    .textStyle(.bodySmall)
                    .foregroundStyle(palette.textSecondary)
                    .padding(.top, Space.x16)
            }
            .padding(.horizontal, Space.x16)
            .padding(.bottom, Space.x24)
            .frame(maxWidth: Size.detailColumn, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .background(palette.surface)
        .task(id: model.copied) {
            guard model.copied != nil, (try? await Task.sleep(for: Motion.copied)) != nil else { return }
            model.copied = nil
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let password = detail.password {
                let done = model.copied == password.name
                Button(done ? "Password copied" : "Copy password") { copy(password) }
                    .buttonStyle(PrimaryButtonStyle(icon: .glyph(.actionCopy), done: done))
                    .accessibilityLabel("Copy password")
                    .accessibilityIdentifier("copy-password")
                    .padding(.horizontal, Space.x16)
                    .padding(.vertical, Space.x12)
                    .frame(maxWidth: Size.detailColumn)
                    .frame(maxWidth: .infinity)
                    .background(palette.surface)
                    .overlay(alignment: .top) {
                        Rectangle()
                            .fill(palette.borderDefault)
                            .frame(height: 1)
                    }
            }
        }
        #if os(macOS)
        .navigationTitle(detail.summary.title)
        #else
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            if enabled {
                ToolbarItem(placement: .primaryAction) {
                    Button("Edit") {
                        model.editSelected()
                    }
                    .accessibilityIdentifier("edit-login")
                }
            }
        }
    }

    private func copy(_ field: ItemFieldView) {
        Task {
            await model.copy(field: field.name, of: detail.summary, label: Messages.label(for: field.name))
        }
    }
}

extension ItemView {
    var password: ItemFieldView? {
        let matches = fields.filter { $0.name == "password" && $0.concealed }
        return matches.count == 1 ? matches.first : nil
    }
}
