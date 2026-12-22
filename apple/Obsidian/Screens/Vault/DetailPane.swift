import ObsidianVault
import SwiftUI

struct DetailPane: View {
    let pushed: Bool
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @State private var leaving: ItemView?

    private var shown: ItemView? {
        model.detail ?? (pushed && model.selected == nil ? leaving : nil)
    }

    var body: some View {
        if !pushed, let draft = model.editing {
            LoginEditorScreen(pushed: false)
                .id(draft.id)
        } else if pushed || model.selected != nil {
            GeometryReader { proxy in
                VStack(spacing: 0) {
                    header(width: proxy.size.width)
                    if let shown {
                        ItemDetailScreen(detail: shown, gutter: gutter(in: proxy.size.width))
                    } else {
                        Spacer(minLength: 0)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(palette.surface)
            .onChange(of: model.detail, initial: true) { _, detail in
                if let detail { leaving = detail }
            }
        } else {
            VStack(spacing: Space.x16) {
                Padlock(size: 56)
                    .opacity(0.7)
                #if os(macOS)
                Text("No item selected")
                    .textStyle(.itemPlace)
                    .foregroundStyle(palette.textSecondary)
                #endif
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background {
                palette.canvas.ignoresSafeArea(edges: .bottom)
            }
        }
    }

    private func gutter(in width: CGFloat) -> CGFloat {
        #if os(macOS)
        Size.detailGutter(in: width)
        #else
        pushed ? Space.x20 : Space.x24
        #endif
    }

    #if os(macOS)
    private func header(width: CGFloat) -> some View {
        HStack(spacing: Space.x8) {
            if let summary = shown?.summary ?? model.selected {
                ItemPlace(summary: summary)
            }
            Spacer(minLength: Space.x8)
            Button("Edit") { model.editSelected() }
                .buttonStyle(QuietKeyStyle())
                .disabled(shown == nil)
                .accessibilityIdentifier("edit-login")
        }
        .frame(minHeight: Size.touch)
        .padding(.leading, Space.x32)
        .padding(.trailing, gutter(in: width))
        .padding(.top, Space.x20 + Space.x2)
        .padding(.bottom, Space.x32)
    }
    #else
    private func header(width _: CGFloat) -> some View {
        HStack(spacing: Space.x8) {
            if pushed {
                BackLink(title: model.scope(for: model.selectedVaultId).name) { model.selected = nil }
            } else if let selected = model.selected {
                Text(model.scope(for: selected.vaultId).name)
                    .textStyle(.itemPlace)
                    .foregroundStyle(palette.textSecondary)
                    .lineLimit(1)
            }
            Spacer(minLength: Space.x8)
            Button {
                model.editSelected()
            } label: {
                Text("Edit")
                    .textStyle(.action)
                    .padding(.horizontal, Space.x12)
                    .frame(minHeight: Size.touch)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .foregroundStyle(shown == nil ? palette.textSecondary : palette.link)
            .disabled(shown == nil)
            .accessibilityIdentifier("edit-login")
        }
        .padding(.leading, pushed ? Space.x20 : Space.x32 + Space.x2)
        .padding(.trailing, pushed ? Space.x8 + Space.x2 : Space.x24 + Space.x2)
        .padding(.top, Space.x4)
        .padding(.bottom, pushed ? Space.x24 : Space.x48)
    }
    #endif
}

struct ItemPlace: View {
    let summary: ItemSummary
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    #if os(macOS)
    private let sizes = (icon: Size.iconRow, gap: Space.x8)
    #else
    private let sizes = (icon: Size.iconError, gap: Space.x4)
    #endif

    var body: some View {
        HStack(spacing: sizes.gap) {
            Icon(model.glyph(for: summary.vaultId), size: sizes.icon)
            Text(model.scope(for: summary.vaultId).name)
            Icon(.chevronRight, size: sizes.icon)
            Text(Messages.kind(summary.kind))
        }
        .textStyle(.itemPlace)
        .lineLimit(1)
        .foregroundStyle(palette.textSecondary)
        .accessibilityElement(children: .combine)
    }
}
