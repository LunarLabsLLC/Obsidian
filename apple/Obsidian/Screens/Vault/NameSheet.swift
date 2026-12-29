#if os(iOS)
import ObsidianVault
import SwiftUI

struct NameLayer: ViewModifier {
    let wide: Bool
    @EnvironmentObject private var model: AppModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var open: Bool { model.naming != nil }
    private var scrim: Color {
        colorScheme == .dark ? .hex(0x180F28).opacity(0.72) : .hex(0x121224).opacity(0.33)
    }

    func body(content: Content) -> some View {
        content
            .ignoresSafeArea(open ? .keyboard : [], edges: .bottom)
            .disabled(open)
            .accessibilityHidden(open)
            .overlay {
                ZStack(alignment: wide ? .center : .bottom) {
                    if let draft = model.naming {
                        scrim
                            .ignoresSafeArea()
                            .onTapGesture {
                                if !draft.changed, !model.savingName { model.naming = nil }
                            }
                            .accessibilityHidden(true)
                            .transition(.opacity)
                        NameSheet(draft: draft, saving: model.savingName, wide: wide)
                            .transition(wide || reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                    }
                }
            }
            .animation(reduceMotion ? Motion.reduced : Motion.standard, value: open)
    }
}

struct NameSheet: View {
    private static let removal = "Saving removes your name."
    let draft: NameDraft
    let saving: Bool
    let wide: Bool
    @State private var contentHeight: CGFloat = 0
    @State private var pull: CGFloat = 0
    @FocusState private var typing: Bool
    @AccessibilityFocusState private var titleFocused: Bool
    @ScaledMetric(relativeTo: .body) private var iconSize = Size.icon
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.verticalSizeClass) private var verticalSizeClass

    private var pinned: Bool { typeSize.pinsActions(in: verticalSizeClass) }
    private var inset: CGFloat { wide ? Space.x24 : Space.x20 }

    var body: some View {
        VStack(spacing: 0) {
            if pinned { header }
            ScrollViewReader { scroll in
                ScrollView {
                    VStack(spacing: 0) {
                        if !pinned { header }
                        fields
                            .padding(.horizontal, Space.x24)
                            .padding(.top, Space.x16)
                            .padding(.bottom, Space.x24)
                        if !pinned { saveKey }
                    }
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { contentHeight = $0 }
                }
                .scrollBounceBehavior(.basedOnSize)
                .frame(maxHeight: contentHeight)
                .onChange(of: draft.error) { reveal(scroll) }
                .onScrollGeometryChange(for: CGFloat.self) { $0.containerSize.height } action: { _, _ in reveal(scroll) }
            }
            if pinned { saveKey }
        }
        .frame(maxWidth: wide ? Size.flowColumn + Space.x48 : Size.detailColumn + Space.x48)
        .background { ground }
        .offset(y: pull)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .accessibilityAction(.escape, close)
        .onAppear { titleFocused = true }
    }

    private var saveKey: some View {
        Button(action: save) {
            BusyLabel(text: "Save", busyText: "Saving", busy: saving)
        }
        .buttonStyle(PrimaryButtonStyle(icon: .actionConfirm, busy: saving, keepsIcon: true, boldIcon: true))
        .disabled(!draft.savable || saving)
        .accessibilityIdentifier("save-name")
        .padding(.horizontal, inset)
        .padding(.bottom, wide ? Space.x24 : typing ? Space.x12 : Size.barBottom)
    }

    @ViewBuilder
    private var ground: some View {
        if wide {
            RoundedRectangle(cornerRadius: Space.x20)
                .fill(palette.surface)
                .overlay {
                    RoundedRectangle(cornerRadius: Space.x20)
                        .strokeBorder(colorScheme == .dark ? palette.borderStrong : .clear, lineWidth: 1)
                }
        } else {
            UnevenRoundedRectangle(topLeadingRadius: Space.x24, topTrailingRadius: Space.x24)
                .fill(palette.surface)
                .ignoresSafeArea(edges: .bottom)
        }
    }

    private var header: some View {
        HStack(spacing: Space.x8) {
            Text(draft.title)
                .textStyle(.sectionTitle)
                .foregroundStyle(palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($titleFocused)
            Spacer(minLength: 0)
            Button(action: close) { Icon(.actionClose) }
                .buttonStyle(IconButtonStyle())
                .disabled(saving)
                .accessibilityLabel("Close")
                .accessibilityIdentifier("close-name")
        }
        .padding(.top, Space.x24)
        .padding(.horizontal, Space.x24)
        .overlay(alignment: .top) {
            if !wide {
                Capsule()
                    .fill(palette.borderStrong)
                    .frame(width: Space.x40, height: Space.x4)
                    .padding(.top, Space.x12)
                    .accessibilityHidden(true)
            }
        }
        .contentShape(.rect)
        .gesture(
            DragGesture(coordinateSpace: .global)
                .onChanged { drag in
                    if !draft.changed, !saving { pull = max(0, drag.translation.height) }
                }
                .onEnded { _ in
                    if pull > Size.touch { close() } else { withAnimation(Motion.standard) { pull = 0 } }
                },
            including: wide || !pinned ? .subviews : .all
        )
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 0) {
            caption("Name")
            PlainField(
                label: "Name",
                text: Binding(get: { draft.name }, set: { model.naming?.name = $0 }),
                prompt: draft.subject == .account ? nil : "For example, Side project",
                invalid: draft.error != nil,
                focus: $typing
            )
            .foregroundStyle(palette.textPrimary)
            .disabled(saving)
            .submitLabel(.done)
            if let error = draft.error {
                FieldError(text: error, small: true)
                    .frame(minHeight: Space.x20)
                    .padding(.top, Space.x4 + Space.x2)
                    .accessibilityIdentifier("name-error")
            } else if draft.removesName {
                Text(Self.removal)
                    .textStyle(.support)
                    .foregroundStyle(palette.textSecondary)
                    .frame(minHeight: Space.x20)
                    .padding(.top, Space.x4 + Space.x2)
                    .task { await announce(Self.removal) }
            }
            if let icon = draft.icon {
                caption("Icon")
                    .padding(.top, draft.error == nil ? Space.x16 : Space.x12)
                picker(icon)
            }
            if draft.refusal == .notSaved {
                Banner(text: "Obsidian could not finish that. Try again.", failure: true, notice: true)
                    .padding(.top, Space.x20)
                    .accessibilityIdentifier("name-not-saved")
            }
        }
    }

    private func caption(_ text: String) -> some View {
        Text(text)
            .textStyle(.fieldLabel, weight: .semibold)
            .foregroundStyle(palette.textPrimary)
            .frame(minHeight: Space.x20)
            .padding(.bottom, Space.x8)
    }

    private func picker(_ chosen: VaultIcon) -> some View {
        let large = typeSize.isAccessibilitySize
        let rows = large ? [VaultIcon.choices.prefix(3), VaultIcon.choices.suffix(3)] : [VaultIcon.choices[...]]
        return VStack(spacing: Space.x8) {
            ForEach(rows, id: \.self) { row in
                HStack(spacing: 0) {
                    ForEach(row, id: \.self) { icon in
                        if icon != row.first { Spacer(minLength: 0) }
                        choice(icon, chosen: icon == chosen)
                            .frame(minWidth: Size.touch, maxWidth: large ? .infinity : Space.x48)
                            .layoutPriority(1)
                    }
                }
            }
        }
        .disabled(saving)
    }

    private func choice(_ icon: VaultIcon, chosen: Bool) -> some View {
        Button {
            model.naming?.icon = icon
        } label: {
            Icon(icon.glyph, size: iconSize, bold: chosen)
                .frame(maxWidth: .infinity, minHeight: max(Space.x48, iconSize + Space.x24))
        }
        .buttonStyle(IconChoiceStyle(chosen: chosen))
        .accessibilityLabel(icon.name)
        .accessibilityAddTraits(chosen ? .isSelected : [])
        .accessibilityIdentifier("vault-icon-\(icon.name.lowercased())")
    }

    private func reveal(_ scroll: ScrollViewProxy) {
        guard draft.error != nil else { return }
        scroll.scrollTo(FieldError.anchor, anchor: .bottom)
    }

    private func save() {
        typing = false
        Task { await model.saveName() }
    }

    private func close() {
        guard !saving else { return }
        model.naming = nil
    }
}

private struct IconChoiceStyle: ButtonStyle {
    let chosen: Bool
    @Environment(\.palette) private var palette

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundStyle(chosen ? palette.link : palette.textSecondary)
            .background(chosen || configuration.isPressed ? palette.selected : .clear, in: .rect(cornerRadius: Radius.xl))
            .contentShape(.rect)
    }
}
#endif
