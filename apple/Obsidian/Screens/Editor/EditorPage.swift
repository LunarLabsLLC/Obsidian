import SwiftUI

struct EditorPage<Back: View, Content: View, Action: View>: View {
    let pushed: Bool
    var typing = false
    @ViewBuilder var back: Back
    @ViewBuilder var content: Content
    @ViewBuilder var action: Action
    @Environment(\.palette) private var palette

    #if os(macOS)
    var body: some View {
        GeometryReader { proxy in
            let gutter = Size.detailGutter(in: proxy.size.width)
            VStack(spacing: 0) {
                HStack(spacing: 0) {
                    back
                        .keyboardShortcut(.cancelAction)
                    Spacer(minLength: 0)
                }
                .frame(minHeight: Size.touch)
                .padding(.horizontal, Space.x24 + Space.x4)
                .padding(.top, Space.x20 + Space.x2)
                .padding(.bottom, Space.x32)
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) { content }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, gutter)
                        .padding(.bottom, Space.x24)
                }
                action
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .padding(.horizontal, gutter)
                    .padding(.top, Space.x12)
                    .padding(.bottom, Space.x24)
            }
        }
        .background(palette.surface)
    }
    #else
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.verticalSizeClass) private var verticalSizeClass

    private var pinned: Bool { typeSize.pinsActions(in: verticalSizeClass) }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: Space.x8) {
                back
                Spacer(minLength: 0)
                Padlock(size: Size.barPadlock)
            }
            .frame(minHeight: Size.touch)
            .padding(.leading, pushed ? Space.x20 : Space.x32 + Space.x2)
            .padding(.trailing, pushed ? Space.x20 : Space.x24 + Space.x4)
            .padding(.top, Space.x4)
            .padding(.bottom, pushed ? Space.x24 : Space.x48)
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    content
                    if !pinned {
                        action
                            .padding(.top, Space.x24)
                    }
                }
                .frame(maxWidth: Size.detailColumn, alignment: .leading)
                .padding(.horizontal, Space.x24)
                .padding(.bottom, Space.x24)
                .frame(maxWidth: .infinity)
            }
        }
        .background(palette.surface)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if pinned {
                KeyBar(typing: typing) { action }
            }
        }
    }
    #endif
}

#if os(iOS)
extension DynamicTypeSize {
    func pinsActions(in height: UserInterfaceSizeClass?) -> Bool {
        !isAccessibilitySize && height != .compact
    }
}
#endif

extension PrimaryButtonStyle {
    static func editor(busy: Bool = false) -> PrimaryButtonStyle {
        #if os(macOS)
        return PrimaryButtonStyle(icon: .actionConfirm, busy: busy, compact: true)
        #else
        return PrimaryButtonStyle(icon: .actionConfirm, busy: busy)
        #endif
    }
}
