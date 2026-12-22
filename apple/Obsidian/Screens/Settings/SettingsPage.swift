import SwiftUI

struct SettingsPage<Content: View>: View {
    let title: String
    #if os(iOS)
    let back: String
    var held = false
    let close: () -> Void
    #endif
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(spacing: 0) {
            #if os(iOS)
            HStack {
                BackLink(title: back, action: close)
                    .disabled(held)
                Spacer(minLength: 0)
            }
            .padding(.leading, Space.x20)
            .padding(.top, Space.x4)
            #endif
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text(title)
                        .textStyle(.pageTitle)
                        .foregroundStyle(palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    content
                }
                #if os(iOS)
                .frame(maxWidth: Size.detailColumn, alignment: .leading)
                .padding(.top, Space.x24)
                #else
                .frame(maxWidth: Size.settingsColumn, alignment: .leading)
                .padding(.top, Space.x48)
                #endif
                .padding(.horizontal, Space.x24)
                .padding(.bottom, Space.x32)
                .frame(maxWidth: .infinity)
            }
        }
        .background(palette.surface)
        #if os(iOS)
        .navigationTitle(title)
        .toolbar(.hidden, for: .navigationBar)
        .navigationBarBackButtonHidden(held)
        #endif
    }
}
