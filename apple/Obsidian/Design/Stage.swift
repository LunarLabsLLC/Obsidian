import SwiftUI
#if os(iOS)
import UIKit
#endif

struct Stage<Actions: View>: View {
    let tagline: String
    let padlock: (phone: CGFloat, wide: CGFloat)
    let wordmark: (phone: CGFloat, wide: CGFloat)
    let column: CGFloat
    var title = "Obsidian"
    var error: String?
    var compact = false
    var sideBySide = false
    @ViewBuilder var actions: (Bool, Bool) -> Actions
    @Environment(\.palette) private var palette
    @State private var landscapePadBottom: CGFloat = 0

    static func wide(_ width: CGFloat) -> Bool {
        #if os(macOS)
        true
        #else
        width >= 600
        #endif
    }

    var body: some View {
        GeometryReader { proxy in
            let wide = Self.wide(proxy.size.width)
            let raisedOnPad = landscapePadBottom > 0
                && landscapePadBottom - proxy.frame(in: .global).maxY > Size.key
            let compactLandscape = compact && (sideBySide || raisedOnPad)
            let tight = compact && (!wide || compactLandscape)
            let layout = sideBySide
                ? AnyLayout(HStackLayout(spacing: Space.x32))
                : AnyLayout(VStackLayout(spacing: 0))
            FlowScroll(error: error) {
                layout {
                    if !sideBySide { Spacer(minLength: 0) }
                    VStack(spacing: 0) {
                        Padlock(size: tight ? 64 : wide ? padlock.wide : padlock.phone)
                        Wordmark(width: wide ? wordmark.wide : wordmark.phone, label: title)
                            .padding(.top, Space.x12)
                        if !tight {
                            Text(tagline)
                                .textStyle(.flowBody)
                                .foregroundStyle(palette.textSecondary)
                                .multilineTextAlignment(.center)
                                .padding(.top, Space.x16)
                        }
                    }
                    .frame(maxWidth: sideBySide ? .infinity : nil)
                    if wide && !sideBySide {
                        Spacer().frame(height: Space.x32)
                    } else if !sideBySide {
                        Spacer(minLength: Space.x32)
                    }
                    actions(wide, compactLandscape)
                        .frame(maxWidth: column)
                    if wide && !sideBySide {
                        Spacer(minLength: 0)
                    }
                }
                .padding(.top, sideBySide ? Space.x16 : max(0, Size.stageTop - proxy.safeAreaInsets.top))
                .padding(.horizontal, Space.x24)
                .padding(.bottom, Space.x16)
                .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                .contentShape(.rect)
            }
            .scrollDismissesKeyboard(sideBySide ? .never : .automatic)
            .scrollBounceBehavior(.basedOnSize)
            .background(alignment: .topLeading) {
                StageFolds(compact: tight, sideBySide: sideBySide)
                    #if os(iOS)
                    .onGeometryChange(for: CGRect.self) { $0.frame(in: .global) } action: { frame in
                        guard UIDevice.current.userInterfaceIdiom == .pad else { return }
                        landscapePadBottom = frame.width > frame.height ? frame.maxY : 0
                    }
                    #endif
                    .ignoresSafeArea()
            }
        }
        .background(palette.surface)
    }
}

private struct StageFolds: View {
    let compact: Bool
    let sideBySide: Bool

    var body: some View {
        GeometryReader { screen in
            let size = screen.size
            ZStack(alignment: .topLeading) {
                #if os(macOS)
                Folds()
                    .frame(width: size.width * 0.52, height: size.height * 0.6)
                Folds()
                    .frame(width: size.width * 0.52, height: size.height * 0.6)
                    .rotationEffect(.degrees(180))
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
                #else
                Folds()
                    .frame(
                        width: size.width * (sideBySide ? 0.6 : 1.48),
                        height: size.height * (compact ? 0.24 : sideBySide ? 0.6 : 0.32)
                    )
                #endif
            }
            .frame(width: size.width, height: size.height, alignment: .topLeading)
        }
        .allowsHitTesting(false)
    }
}
