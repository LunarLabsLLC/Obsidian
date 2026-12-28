#if os(iOS)
import SwiftUI

struct SignInScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var scanning = false
    @FocusState private var accountFocused: Bool
    @FocusState private var keyFocused: Bool
    @FocusState private var passwordFocused: Bool

    private var hosted: Bool { model.usesMoonstead }

    private var typing: Bool { accountFocused || keyFocused || passwordFocused }

    private var ready: Bool { model.canOpenVault && !model.busy }

    var body: some View {
        SignInPage(
            title: hosted ? "Open your vault" : "Log in",
            subtitle: ServerName.shown(model.server),
            text: hosted
                ? "Your Secret Key is in your recovery kit. You enter it once on each new device."
                : "Your Account ID and Secret Key are in your recovery kit. You enter them once on each new device.",
            typing: typing
        ) {
            model.leaveSignIn()
        } content: {
            fields
                .disabled(model.busy)
                .padding(.top, Space.x16)
            Button("Scan your recovery kit", action: scan)
                .buttonStyle(TextButtonStyle(style: .linkAction))
                .disabled(model.busy)
                .padding(.top, Space.x8)
                .accessibilityIdentifier("scan-kit")
            VStack(spacing: Space.x12) {
                if let notice = model.signInFault?.notice {
                    Banner(text: notice, failure: true, notice: true)
                        .accessibilityIdentifier("sign-in-notice")
                }
                if hosted { AccountPasswordNotice() }
            }
            .padding(.top, Space.x12)
        } action: {
            Button(action: open) {
                BusyLabel(text: actionTitle, busyText: hosted ? "Opening" : "Logging in", busy: model.busy)
            }
            .buttonStyle(PrimaryButtonStyle(busy: model.busy, keepsIcon: true))
            .disabled(!ready)
            .accessibilityIdentifier("open-vault")
        }
        .onChange(of: model.typed) { _, _ in model.signInFault = nil }
        .onChange(of: model.signInFault) { _, fault in focus(on: fault) }
        .onChange(of: model.generation) { _, _ in scanning = false }
        .sheet(isPresented: $scanning) {
            KitScannerSheet(read: { model.useKit($0) }) { scanning = false }
        }
    }

    private var actionTitle: String {
        if model.signInFault?.retries == true { return "Try again" }
        return hosted ? "Open vault" : "Log in"
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: Space.x16) {
            if !hosted {
                field("Account ID", error: accountError) {
                    PlainField(
                        label: "Account ID", text: $model.typed.account, prompt: "Account ID", keyboard: .code,
                        invalid: accountError != nil, focus: $accountFocused
                    )
                    .submitLabel(.next)
                    .onSubmit { keyFocused = true }
                }
            }
            field("Secret Key", error: keyError) {
                SecretField(
                    label: "Secret Key", text: $model.typed.secretKey, prompt: "Secret Key",
                    invalid: keyError != nil, focus: $keyFocused
                ) {
                    passwordFocused = true
                }
            }
            field("Master password", error: passwordError) {
                SecretField(
                    label: "Master password", text: $model.typed.password, prompt: "Master password",
                    invalid: passwordError != nil, focus: $passwordFocused, submit: open
                )
            }
        }
    }

    private func field(_ label: String, error: String?, @ViewBuilder input: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: Space.x8) {
            if typeSize.isAccessibilitySize { FieldLabel(text: label) }
            input()
            if let error {
                FieldError(text: error)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sign-in-error")
            }
        }
    }

    private var accountError: String? {
        if case .account(let text) = model.signInFault { return text }
        return nil
    }

    private var keyError: String? {
        if case .secretKey(let text) = model.signInFault { return text }
        return nil
    }

    private var passwordError: String? {
        if case .password(let text) = model.signInFault { return text }
        return nil
    }

    private func focus(on fault: SignInFault?) {
        guard let fault else { return }
        accountFocused = accountError != nil && !typeSize.isAccessibilitySize
        keyFocused = keyError != nil && !typeSize.isAccessibilitySize
        passwordFocused = passwordError != nil && !typeSize.isAccessibilitySize
        guard fault.notice != nil else { return }
        accountFocused = false
        keyFocused = false
        passwordFocused = false
    }

    private func open() {
        guard ready else { return }
        Task { await model.openVault() }
    }

    private func scan() {
        Task {
            if await KitScannerSheet.allowed() {
                scanning = model.phase == .signIn
            } else {
                model.signInFault = .kit(Messages.noCamera)
            }
        }
    }
}
#endif
