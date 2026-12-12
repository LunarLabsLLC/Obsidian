import ObsidianVault
import SwiftUI

@main
struct ObsidianApp: App {
    @StateObject private var model: AppModel
    #if os(iOS)
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    #endif

    init() {
        let directory = VaultSession.defaultDirectory()
        let service = "gg.scala.obsidian"
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-obsidian-reset") {
            VaultSession.reset(directory: directory, service: service)
        }
        #endif
        let session = try! VaultSession(directory: directory, service: service)
        _model = StateObject(wrappedValue: AppModel(session: session))
    }

    private static var forcedScheme: ColorScheme? {
        #if DEBUG
        switch UserDefaults.standard.string(forKey: "obsidian-appearance") {
        case "dark": return .dark
        case "light": return .light
        default: return nil
        }
        #else
        nil
        #endif
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .preferredColorScheme(ObsidianApp.forcedScheme)
        }
        #if os(macOS)
        .defaultSize(width: 980, height: 680)
        #endif
    }
}

struct PrivacyCover: View {
    @Environment(\.palette) private var palette

    var body: some View {
        ZStack {
            palette.surface
            BrandMark(size: 48)
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
        .accessibilityIdentifier("privacy-cover")
    }
}

struct ToastLayer: ViewModifier {
    let active: Bool
    var gap = Space.x32
    @EnvironmentObject private var model: AppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content
            .overlay(alignment: .bottom) {
                if active, let toast = model.toast {
                    Toast(text: toast.text, failure: toast.failure) { model.toast = nil }
                        .padding(.horizontal, Space.x16)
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
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @State private var leftForeground = false

    var body: some View {
        let palette = Palette.of(colorScheme)
        return ZStack {
            palette.surface.ignoresSafeArea()
            switch model.phase {
            case .welcome:
                WelcomeScreen()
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
        .modifier(ToastLayer(active: model.phase != .open))
        .overlay {
            if PrivacyCoverRule.covers(phase: model.phase, enteringKey: model.enteringKey, scene: scenePhase) {
                PrivacyCover()
            }
        }
        .environment(\.palette, palette)
        .tint(palette.textPrimary)
        .onChange(of: scenePhase) { _, phase in
            #if os(iOS)
            if phase == .background {
                model.sceneLeftForeground()
                leftForeground = true
            }
            if phase == .active, leftForeground {
                leftForeground = false
                Task { await model.cameBackToForeground() }
            }
            #endif
        }
        .task {
            await model.offerBiometrics()
        }
    }
}
