import ObsidianVault
import SwiftUI

@main
struct ObsidianApp: App {
    @StateObject private var model: AppModel
    #if os(iOS)
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @AppStorage(Appearance.key) private var appearance = Appearance.system
    #else
    @NSApplicationDelegateAdaptor(QuitGuard.self) private var quitGuard
    #endif

    init() {
        AppFont.register()
        let directory = VaultSession.defaultDirectory()
        let service = "gg.scala.obsidian"
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-obsidian-reset") {
            VaultSession.reset(directory: directory, service: service)
            #if os(iOS)
            UserDefaults.standard.removeObject(forKey: Appearance.key)
            #endif
        }
        #endif
        let session = try! VaultSession(directory: directory, service: service)
        let model = AppModel(session: session)
        #if DEBUG && os(iOS)
        SignInStage.requested?.link(directory)
        SignInStage.requested?.show(in: model)
        #endif
        _model = StateObject(wrappedValue: model)
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                #if os(macOS)
                .frame(minWidth: 680, minHeight: 520)
                .onAppear { quitGuard.model = model }
                #else
                .background { WindowAppearance(appearance: appearance) }
                #endif
        }
        #if os(macOS)
        .defaultSize(width: 1440, height: 860)
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(after: .sidebar) { SidebarCommand() }
        }
        #endif
    }
}

struct PrivacyCover: View {
    @Environment(\.palette) private var palette

    var body: some View {
        ZStack {
            palette.surface
            Padlock(size: 80)
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
        .accessibilityIdentifier("privacy-cover")
    }
}

#if os(macOS)
private struct SidebarCommand: View {
    @AppStorage(VaultSidebarMode.collapsedKey) private var collapsed = false

    var body: some View {
        Button(collapsed ? "Expand vault sidebar" : "Collapse vault sidebar") { collapsed.toggle() }
    }
}
#endif

struct ToastLayer: ViewModifier {
    let active: Bool
    var gap = Space.x32
    @EnvironmentObject private var model: AppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content
            .overlay(alignment: .bottom) {
                if active, let toast = model.toast {
                    bar(toast)
                        .padding(.horizontal, Space.x20)
                        .padding(.bottom, gap)
                        .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                        .task(id: toast.id) {
                            guard !toast.failure, !toast.stays else { return }
                            try? await Task.sleep(for: .seconds(4))
                            if !Task.isCancelled, model.toast?.id == toast.id { model.toast = nil }
                        }
                }
            }
            .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.toast)
    }

    @ViewBuilder
    private func bar(_ toast: ToastMessage) -> some View {
        if toast.copied {
            CopiedBar(text: toast.text) { model.toast = nil }
        } else {
            Toast(text: toast.text, failure: toast.failure) { model.toast = nil }
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @State private var cover = PrivacyCoverState()

    var body: some View {
        let palette = Palette.of(colorScheme)
        return ZStack {
            palette.surface.ignoresSafeArea()
            #if os(macOS)
            VStack(spacing: 0) {
                WindowBar()
                screen
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .ignoresSafeArea(.container, edges: .top)
            #else
            screen
            #endif
        }
        .modifier(ToastLayer(active: model.phase != .open))
        .overlay {
            if cover.covers(phase: model.phase, enteringKey: model.enteringKey, scene: scenePhase) {
                PrivacyCover()
            }
        }
        .environment(\.palette, palette)
        .tint(palette.textPrimary)
        .onChange(of: scenePhase) { _, phase in
            var next = cover
            let effect = next.apply(phase, to: model)
            cover = next
            if effect == .offerBiometrics {
                Task { await model.cameBackToForeground() }
            }
        }
        .task {
            await model.offerBiometrics()
        }
    }

    @ViewBuilder
    private var screen: some View {
        switch model.phase {
        case .welcome:
            WelcomeScreen()
        case .browser, .signIn, .instance:
            signIn
        case .creating:
            CreateVaultScreen()
        case .recoveryKey(let key):
            RecoveryKeyScreen(recoveryKey: key)
        case .locked:
            UnlockScreen()
                .id(model.generation)
        case .newPassword:
            NewPasswordScreen()
        case .open:
            VaultScreen()
        }
    }

    @ViewBuilder
    private var signIn: some View {
        #if os(iOS)
        switch model.phase {
        case .browser: BrowserScreen()
        case .signIn: SignInScreen()
        default: InstanceScreen()
        }
        #else
        EmptyView()
        #endif
    }
}
