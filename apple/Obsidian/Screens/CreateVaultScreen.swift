import ObsidianVault
import SwiftUI
#if os(iOS)
import UIKit
#endif

struct CreateVaultScreen: View, PrintsNoSecrets {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var password = ""
    @State private var repeated = ""
    @State private var withBiometrics = false

    private var ready: Bool {
        model.accepts(password) && password == repeated && !model.busy
    }

    var body: some View {
        #if os(iOS)
        if typeSize.isAccessibilitySize {
            form
        } else if UIDevice.current.userInterfaceIdiom == .phone {
            VStack(spacing: 0) {
                form
                actions.padding(.bottom, Space.x4)
            }
        } else {
            insetForm
        }
        #else
        insetForm
        #endif
    }

    private var insetForm: some View {
        form.safeAreaInset(edge: .bottom) { actions }
    }

    private var form: some View {
        FlowScroll(error: NewPasswordFields.mismatch(password, repeated)) {
            VStack(alignment: .leading, spacing: Space.x20) {
                VStack(alignment: .leading, spacing: Space.x4) {
                    Text("Create your vault")
                        .textStyle(.display)
                        .foregroundStyle(palette.textPrimary)
                    Text("Your master password unlocks this vault on this device. It is never sent anywhere.")
                        .textStyle(.body)
                        .foregroundStyle(palette.textSecondary)
                }

                NewPasswordFields(label: "Master password", password: $password, repeated: $repeated) {
                    if ready { create() }
                }

                if let biometry = model.biometry {
                    VStack(alignment: .leading, spacing: Space.x4) {
                        Toggle(isOn: $withBiometrics) {
                            Text("Unlock with \(biometry.name)")
                                .textStyle(.body)
                                .foregroundStyle(palette.textPrimary)
                        }
                        .tint(palette.accent)
                        .accessibilityIdentifier("use-biometry")
                        Text("Your master password still unlocks the vault.")
                            .textStyle(.bodySmall)
                            .foregroundStyle(palette.textSecondary)
                    }
                }

                Banner(
                    text: """
                    Obsidian cannot reset a forgotten master password. \
                    The Recovery Key shown next is the way back in, so save it.
                    """
                )
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
            if typeSize.isAccessibilitySize { actions }
        }
        .safeAreaInset(edge: .top, alignment: .leading) {
            Button {
                model.phase = .welcome
            } label: {
                Icon(.chevronLeft)
            }
            .buttonStyle(IconButtonStyle())
            .disabled(model.busy)
            .accessibilityLabel("Back")
            .accessibilityIdentifier("back")
            .padding(.horizontal, Space.x12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(palette.surface)
        }
    }

    private var actions: some View {
        ActionBar {
            if let failure = model.failure {
                Banner(text: failure, failure: true) { model.failure = nil }
            }
            Button {
                create()
            } label: {
                BusyLabel(text: "Create vault", busyText: "Creating", busy: model.busy)
            }
            .buttonStyle(PrimaryButtonStyle(busy: model.busy))
            .disabled(!ready)
            .accessibilityIdentifier("create")
        }
    }

    private func create() {
        let password = password
        let withBiometrics = withBiometrics && model.biometry != nil
        Task { await model.createVault(password: password, withBiometrics: withBiometrics) }
    }
}
