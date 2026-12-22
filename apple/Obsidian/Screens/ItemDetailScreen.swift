import ObsidianVault
import SwiftUI

struct ItemDetailScreen: View {
    let detail: ItemView
    let gutter: CGFloat
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.openURL) private var openURL

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    title
                        .padding(.bottom, Space.x20)
                    ForEach(detail.fields, id: \.name) { field in
                        row(field, last: field.name == detail.fields.last?.name)
                    }
                    #if os(iOS)
                    Text("Changed \(Recency.changed(detail.summary.updatedUnixSeconds))")
                        .textStyle(.support)
                        .foregroundStyle(palette.textSecondary)
                        .padding(.top, Space.x16)
                    #endif
                }
                .padding(.horizontal, gutter)
                .padding(.bottom, Space.x24)
                #if os(iOS)
                .frame(maxWidth: Size.detailColumn + gutter * 2)
                #endif
                .frame(maxWidth: .infinity)
            }
            #if os(macOS)
            Text("Modified \(Recency.day(detail.summary.updatedUnixSeconds))")
                .textStyle(.rowDetail)
                .foregroundStyle(palette.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, gutter)
                .padding(.top, Space.x12)
                .padding(.bottom, Space.x32 + Space.x4)
            #endif
        }
        .task(id: model.copied) {
            guard model.copied != nil, (try? await Task.sleep(for: Motion.copied)) != nil else { return }
            model.copied = nil
        }
        #if os(iOS)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let password = detail.password {
                copyKey(password)
                    .padding(.horizontal, Space.x20)
                    .padding(.top, Space.x16)
                    .padding(.bottom, Size.barBottom)
                    .overlay(alignment: .top) { Hairline() }
                    .frame(maxWidth: Size.detailColumn + Space.x48)
                    .frame(maxWidth: .infinity)
                    .background(palette.surface)
            }
        }
        #endif
    }

    private var title: some View {
        #if os(macOS)
        let gap = Space.x20
        #else
        let gap = Space.x16
        #endif
        return HStack(spacing: gap) {
            ItemTile(item: detail.summary, size: Size.tileHead)
            VStack(alignment: .leading, spacing: Space.x4) {
                Text(detail.summary.title)
                    .textStyle(.itemTitle)
                    .foregroundStyle(palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                #if os(macOS)
                if let host = detail.summary.host, !host.isEmpty {
                    Text(host)
                        .textStyle(.note)
                        .foregroundStyle(palette.textSecondary)
                }
                #else
                ItemPlace(summary: detail.summary)
                #endif
            }
            Spacer(minLength: 0)
        }
    }

    private func row(_ field: ItemFieldView, last: Bool) -> some View {
        let label = Messages.label(for: field.name)
        let site = field.name == "url" && !field.concealed ? field.value.flatMap(Website.init) : nil
        let note = field.name == "note" && !field.concealed
        return ValueRow(
            label: label,
            value: site.map { address($0) } ?? Text(field.value ?? ""),
            style: note ? .note : .value,
            concealed: field.concealed,
            revealed: model.revealed[field.name],
            last: last
        ) {
            if field.concealed {
                revealButton(field, label: label.lowercased())
            }
            if let site {
                Button {
                    openURL(site.url)
                } label: {
                    Icon(.actionOpen)
                }
                .buttonStyle(IconButtonStyle(strong: Self.strong))
                .accessibilityLabel("Open \(label.lowercased())")
                .accessibilityIdentifier("open-\(label.lowercased())")
                .help("Open \(label.lowercased())")
            }
            if field.name == detail.password?.name {
                #if os(macOS)
                copyKey(field)
                    .padding(.leading, Space.x8)
                #endif
            } else if !note {
                copyButton(field, label: label.lowercased())
            }
        }
        .contextMenu {
            if note {
                Button("Copy \(label.lowercased())") { copy(field) }
            }
        }
    }

    private func address(_ site: Website) -> Text {
        #if os(macOS)
        Text(verbatim: site.host + site.rest)
        #else
        Text("\(Text(verbatim: site.host))\(Text(verbatim: site.rest).foregroundStyle(palette.textSecondary))")
        #endif
    }

    #if os(macOS)
    private static let strong = false
    #else
    private static let strong = true
    #endif

    private func revealButton(_ field: ItemFieldView, label: String) -> some View {
        let shown = model.revealed[field.name] != nil
        let name = "\(shown ? "Hide" : "Show") \(label)"
        return Button {
            Task { await model.toggleReveal(field: field.name, of: detail.summary) }
        } label: {
            Icon(shown ? .actionConceal : .actionReveal)
        }
        .buttonStyle(IconButtonStyle(strong: Self.strong))
        .accessibilityLabel(name)
        .accessibilityIdentifier("reveal-\(label)")
        .help(name)
    }

    private func copyButton(_ field: ItemFieldView, label: String) -> some View {
        Button {
            copy(field)
        } label: {
            Icon(.actionCopy)
        }
        .buttonStyle(IconButtonStyle(strong: Self.strong))
        .accessibilityLabel("Copy \(label)")
        .accessibilityIdentifier("copy-\(label)")
        .help("Copy \(label)")
    }

    private func copyKey(_ password: ItemFieldView) -> some View {
        #if os(macOS)
        let compact = true
        #else
        let compact = false
        #endif
        let done = model.copied == password.name
        return Button(done ? "Password copied" : "Copy password") { copy(password) }
            .buttonStyle(PrimaryButtonStyle(icon: .actionCopy, done: done, compact: compact))
            .accessibilityLabel("Copy password")
            .accessibilityIdentifier("copy-password")
    }

    private func copy(_ field: ItemFieldView) {
        #if os(macOS)
        let quietly = field.name == detail.password?.name
        #else
        let quietly = false
        #endif
        Task {
            await model.copy(
                field: field.name, of: detail.summary, label: Messages.label(for: field.name), quietly: quietly
            )
        }
    }
}

extension ItemView {
    var password: ItemFieldView? {
        let matches = fields.filter { $0.name == "password" && $0.concealed }
        return matches.count == 1 ? matches.first : nil
    }
}
