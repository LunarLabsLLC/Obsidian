import ObsidianVault
import SwiftUI

@main
struct ObsidianApp: App {
    @StateObject private var model: AppModel

    init() {
        let directory = VaultSession.defaultDirectory()
        let service = "gg.scala.obsidian"
        if ProcessInfo.processInfo.arguments.contains("-obsidian-reset") {
            VaultSession.reset(directory: directory, service: service)
        }
        let session = try! VaultSession(directory: directory, service: service)
        _model = StateObject(wrappedValue: AppModel(session: session))
    }

    private static var forcedScheme: ColorScheme? {
        switch UserDefaults.standard.string(forKey: "obsidian-appearance") {
        case "dark": return .dark
        case "light": return .light
        default: return nil
        }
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

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
            case .open:
                VaultScreen()
            }
        }
        .environment(\.palette, palette)
        .tint(palette.textPrimary)
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                Toast(text: toast.text) { model.toast = nil }
                    .padding(.bottom, Space.x32)
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                    .task(id: toast.id) {
                        try? await Task.sleep(for: .seconds(4))
                        if model.toast?.id == toast.id { model.toast = nil }
                    }
            }
        }
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.toast)
        .overlay {
            if model.obscured {
                PrivacyCover()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            #if os(iOS)
            model.obscured = phase != .active && model.phase != .welcome
            if phase == .background {
                model.lockIfOpen()
            }
            #endif
        }
        .onReceive(Locking.deviceLocked) { _ in
            model.lockIfOpen()
        }
    }
}
