import SwiftUI

struct NewPasswordScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @State private var password = ""
    @State private var repeated = ""

    private var ready: Bool {
        model.accepts(password) && password == repeated && !model.busy
    }

    var body: some View {
        ScrollView {
            VStack(spacing: Space.x20) {
                FlowHeading(
                    title: "Set a new master password",
                    text: """
                    Your Recovery Key opened this vault. Choose a new master password to unlock it from now on. \
                    It replaces the old one.
                    """
                )
                NewPasswordFields(label: "New master password", password: $password, repeated: $repeated) {
                    save()
                }
                .disabled(model.busy)
                Banner(
                    text: """
                    Your Recovery Key does not change and still opens this vault, so keep it. If you skip this step, \
                    you will need it again whenever you cannot remember your master password.
                    """
                )
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom) {
            ActionBar {
                if let failure = model.failure {
                    Banner(text: failure, failure: true) { model.failure = nil }
                }
                Button {
                    save()
                } label: {
                    BusyLabel(text: "Set master password", busyText: "Saving", busy: model.busy)
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!ready)
                .accessibilityIdentifier("set-password")

                Button("Not now") {
                    Task { await model.skipNewPassword() }
                }
                .buttonStyle(TextButtonStyle())
                .disabled(model.busy)
                .accessibilityIdentifier("skip-password")
            }
        }
    }

    private func save() {
        guard ready else { return }
        let password = password
        Task { await model.setMasterPassword(password) }
    }
}
