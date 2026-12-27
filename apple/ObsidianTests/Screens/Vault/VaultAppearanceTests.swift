#if os(iOS)
import ObsidianVault
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class VaultAppearanceTests: XCTestCase {
    private func openedVault() async -> AppModel {
        let fake = FakeVault(created: true)
        fake.catalog.append(VaultView(id: "homelab", name: "Homelab", personal: false, icon: .server))
        fake.savedName = "Mara Demo"
        fake.seed(["Example Mail"])
        fake.seed(["Homelab router"], vaultId: "homelab")
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    private func pictures(of view: some View, named name: String, showing texts: [String]) async throws {
        let tablet = UIDevice.current.userInterfaceIdiom == .pad
        for (scheme, style) in [("light", UIUserInterfaceStyle.light), ("dark", .dark)] {
            let window = try await hostedWindow(
                view.environment(\.horizontalSizeClass, tablet ? .regular : .compact),
                size: tablet ? CGSize(width: 1180, height: 820) : nil
            )
            window.overrideUserInterfaceStyle = style
            window.makeKeyAndVisible()
            try await Task.sleep(for: .seconds(1.5))
            let image = try snapshot(of: window, named: "\(name)-\(scheme)")
            if let folder = ProcessInfo.processInfo.environment["OBSIDIAN_SHOTS"] {
                let file = URL(fileURLWithPath: folder).appendingPathComponent("\(name)-\(scheme).png")
                try XCTUnwrap(image.pngData()).write(to: file)
            }
            let screen = try recognizedText(in: image)
            for text in texts {
                XCTAssertTrue(screen.contains { $0.contains(text) }, "\(text) is missing in \(scheme): \(screen)")
            }
        }
    }

    func testAnItemShowsTheVaultItIsIn() async throws {
        let model = await openedVault()
        await model.open(try XCTUnwrap(model.items.first { $0.title == "Homelab router" }))
        XCTAssertEqual(model.glyph(for: "homelab"), .vaultServers)
        try await pictures(
            of: RootView().environmentObject(model), named: "40-vault-icon", showing: ["Homelab router", "Login"]
        )
    }

    func testSettingsShowTheAccountName() async throws {
        let model = await openedVault()
        try await pictures(
            of: SettingsPicture().environmentObject(model), named: "41-account-name",
            showing: ["Mara Demo", "Appearance"]
        )
    }

    func testTheAccountRowKeepsItsHeightWithALongName() {
        for name in ["Mara Demo", String(repeating: "Mara Demo ", count: 25)] {
            let size = UIHostingController(rootView: AccountRow(name: name).environment(\.dynamicTypeSize, .large))
                .sizeThatFits(in: CGSize(width: 345, height: 1000))
            XCTAssertEqual(size.height, 42, accuracy: 0.5)
            XCTAssertLessThanOrEqual(size.width, 345)
        }
    }
}

private struct SettingsPicture: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        NavigationStack { VaultSettingsScreen {} }
            .environment(\.palette, .of(colorScheme))
    }
}
#endif
