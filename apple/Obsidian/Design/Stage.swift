import SwiftUI

struct Stage<Actions: View>: View {
    let tagline: String
    let padlock: (phone: CGFloat, wide: CGFloat)
    let wordmark: (phone: CGFloat, wide: CGFloat)
    let column: CGFloat
    var title = "Obsidian"
    var error: String?
    var compact = false
    @ViewBuilder var actions: (Bool) -> Actions
    @Environment(\.palette) private var palette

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
            let tight = compact && !wide
            FlowScroll(error: error) {
                VStack(spacing: 0) {
                    Spacer(minLength: 0)
                    VStack(spacing: 0) {
                        Padlock(size: wide ? padlock.wide : tight ? 64 : padlock.phone)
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
                    if wide {
                        Spacer().frame(height: Space.x32)
                    } else {
                        Spacer(minLength: Space.x32)
                    }
                    actions(wide)
                        .frame(maxWidth: column)
                    if wide {
                        Spacer(minLength: 0)
                    }
                }
                .padding(.top, max(0, Size.stageTop - proxy.safeAreaInsets.top))
                .padding(.horizontal, Space.x24)
                .padding(.bottom, Space.x16)
                .frame(maxWidth: .infinity, minHeight: proxy.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
            .background(alignment: .topLeading) {
                StageFolds(compact: tight)
            }
        }
        .background(palette.surface)
    }
}

private struct StageFolds: View {
    let compact: Bool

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
                    .frame(width: size.width * 1.48, height: size.height * (compact ? 0.24 : 0.32))
                #endif
            }
            .frame(width: size.width, height: size.height, alignment: .topLeading)
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
    }
}
