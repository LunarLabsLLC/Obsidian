import SwiftUI

struct Stage<Actions: View>: View {
    let tagline: String
    let padlock: (phone: CGFloat, wide: CGFloat)
    let wordmark: (phone: CGFloat, wide: CGFloat)
    let column: CGFloat
    var title = "Obsidian"
    var error: String?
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
            FlowScroll(error: error) {
                VStack(spacing: 0) {
                    Spacer(minLength: 0)
                    VStack(spacing: 0) {
                        Padlock(size: wide ? padlock.wide : padlock.phone)
                        Wordmark(width: wide ? wordmark.wide : wordmark.phone, label: title)
                            .padding(.top, Space.x24)
                        Text(tagline)
                            .textStyle(.flowBody)
                            .foregroundStyle(palette.textSecondary)
                            .multilineTextAlignment(.center)
                            .padding(.top, Space.x16)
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
                StageFolds(wide: wide)
            }
        }
        .background(palette.surface)
    }
}

private struct StageFolds: View {
    let wide: Bool

    var body: some View {
        GeometryReader { screen in
            let size = screen.size
            ZStack(alignment: .topLeading) {
                if wide {
                    Folds()
                        .frame(width: size.width * 0.52, height: size.height * 0.6)
                    Folds()
                        .frame(width: size.width * 0.52, height: size.height * 0.6)
                        .rotationEffect(.degrees(180))
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
                } else {
                    Folds()
                        .frame(width: size.width * 1.48, height: size.height * 0.32)
                }
            }
            .frame(width: size.width, height: size.height, alignment: .topLeading)
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
    }
}
