#if os(iOS)
import ObsidianVault
import SwiftUI

struct InstanceScreen: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if let candidate = model.candidate {
            InstanceWarning(candidate: candidate)
        } else {
            InstanceAddress()
        }
    }
}

private struct InstanceAddress: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize
    @FocusState private var focused: Bool

    var body: some View {
        SignInPage(
            title: "Change Instance URL",
            text: "An instance is the Obsidian server that keeps your encrypted vault.",
            typing: focused
        ) {
            model.leaveSignIn()
        } content: {
            VStack(spacing: 0) {
                Button {
                    model.useInstance(nil)
                } label: {
                    SettingRow(glyph: .actionLock, title: "Moonstead (default)") { EmptyView() }
                }
                .buttonStyle(.plain)
                .disabled(model.busy)
                .accessibilityIdentifier("instance-moonstead")
                Hairline()
                SettingRow(glyph: .itemServer, title: "Self-hosted") {
                    Icon(.actionConfirm)
                        .foregroundStyle(palette.textSecondary)
                        .padding(.trailing, Space.x4)
                }
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isSelected)
            }
            .padding(.top, Space.x4)

            VStack(alignment: .leading, spacing: Space.x8) {
                if typeSize.isAccessibilitySize { FieldLabel(text: "Server address") }
                PlainField(
                    label: "Server address", text: $model.address, prompt: "Server address", keyboard: .url,
                    invalid: model.fieldFailure != nil, focus: $focused
                )
                .submitLabel(.go)
                .onSubmit(check)
                .disabled(model.busy)
                .accessibilityIdentifier("server-address")
                if let failure = model.fieldFailure {
                    FieldError(text: failure)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("address-error")
                } else {
                    SignInText("Ask the person who runs the server for this address. It must start with https://.")
                }
            }
            .padding(.top, Space.x8)
        } action: {
            Button(action: check) {
                BusyLabel(text: "Check address", busyText: "Checking", busy: model.busy)
            }
            .buttonStyle(PrimaryButtonStyle(busy: model.busy))
            .disabled(model.busy)
            .accessibilityIdentifier("check-address")
        }
        .onChange(of: model.address) { _, _ in model.fieldFailure = nil }
    }

    private func check() {
        Task { await model.checkInstance() }
    }
}

private struct InstanceWarning: View {
    let candidate: CheckedServer
    @EnvironmentObject private var model: AppModel

    var body: some View {
        SignInPage(
            title: "Use this instance?",
            text: "It answered as an Obsidian server. Obsidian cannot check who runs it.",
            back: "Back"
        ) {
            model.candidate = nil
        } content: {
            ValueRow(label: "Server address", value: Text(verbatim: candidate.serverUrl), style: .address) {
                EmptyView()
            }
            Banner(text: "Only continue if you know who runs it.", warning: true, notice: true)
                .padding(.top, Space.x20)
            SignInText(
                """
                They can see your Account ID, when you connect, your network address and how much you store. \
                They cannot read your vault, and your master password is not sent to them. \
                They decide whether the service keeps running.
                """
            )
            .padding(.top, Space.x12)
        } action: {
            VStack(spacing: Space.x4) {
                Button("Use \(ServerName.host(of: candidate.serverUrl))") {
                    model.useInstance(candidate)
                }
                .buttonStyle(PrimaryButtonStyle(icon: .actionConfirm))
                .accessibilityIdentifier("use-instance")
                Button("Keep \(ServerName.shown(model.server))") {
                    model.leaveSignIn()
                }
                .buttonStyle(TextButtonStyle(style: .linkAction))
                .accessibilityIdentifier("keep-instance")
            }
        }
    }
}
#endif
