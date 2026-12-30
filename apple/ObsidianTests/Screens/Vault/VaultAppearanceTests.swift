#if os(iOS)
import ObsidianVault
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class VaultAppearanceTests: XCTestCase {
    private func openedVault(
        _ fake: FakeVault = FakeVault(created: true), named name: String? = "Mara Demo", homelab: String = "Homelab"
    ) async -> AppModel {
        fake.catalog.append(VaultView(id: "homelab", name: homelab, personal: false, icon: .server))
        fake.savedName = name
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

    func testSettingsWithoutANameStillOffersOne() async throws {
        let model = await openedVault(named: nil)
        try await pictures(
            of: SettingsPicture().environmentObject(model), named: "56-no-account-name", showing: ["Name", "Appearance"]
        )
    }

    private func renaming(_ fake: FakeVault = FakeVault(created: true), homelab: String = "Homelab") async -> AppModel {
        let model = await openedVault(fake, homelab: homelab)
        await model.selectVault("homelab")
        model.renameVault()
        return model
    }

    private func namePictures(_ model: AppModel, named name: String, showing texts: [String]) async throws {
        try await pictures(of: RootView().environmentObject(model), named: name, showing: texts)
    }

    func testRenamingAVault() async throws {
        let model = await renaming()
        try await namePictures(model, named: "57-rename", showing: ["Rename vault", "Homelab", "Icon", "Save"])
        model.naming?.name = ""
        try await namePictures(
            model, named: "58-rename-empty", showing: ["For example, Side project", "Give the vault a name."]
        )
        model.naming?.name = "Paperwork for the summer house, the garden, the boat and every receipt since 1998"
        model.naming?.refusal = .tooLong
        try await namePictures(
            model, named: "59-rename-too-long", showing: ["Paperwork", "This name is too long. Use a shorter one."]
        )
        let long = await renaming(homelab: "Paperwork for the summer house renovation and the garden")
        try await namePictures(long, named: "60-rename-long", showing: ["Rename vault", "Paperwork"])
    }

    func testSavingAVaultNameAndAFailedSave() async throws {
        let fake = FakeVault(created: true)
        let model = await renaming(fake)
        let gate = DispatchSemaphore(value: 0)
        model.naming?.name = "Lab"
        fake.nameFailure = .NameNotAllowed
        fake.during = { gate.wait() }
        let save = Task { await model.saveName() }
        defer { gate.signal() }
        for _ in 0..<100 where !model.savingName {
            try await Task.sleep(for: .milliseconds(10))
        }
        try await namePictures(model, named: "61-rename-saving", showing: ["Lab", "Saving"])
        gate.signal()
        await save.value
        try await namePictures(model, named: "62-rename-not-saved", showing: ["Lab", "Try again.", "Save"])
        fake.nameFailure = nil
        fake.catalog.removeLast()
        await model.saveName()
        try await namePictures(model, named: "68-rename-deleted", showing: ["Lab", "This vault was deleted.", "Save"])
    }

    func testChangingTheAccountName() async throws {
        let model = await openedVault()
        model.changeName()
        try await namePictures(model, named: "63-name", showing: ["Change name", "Mara Demo", "Save"])
        model.naming?.name = ""
        try await namePictures(model, named: "64-name-removed", showing: ["Saving removes your name."])
        model.naming?.name = "Mara Demo, who looks after the summer house, the garden and the boat"
        model.naming?.refusal = .tooLong
        try await namePictures(
            model, named: "65-name-too-long", showing: ["Mara Demo", "This name is too long. Use a shorter one."]
        )
        let unnamed = await openedVault(named: nil)
        unnamed.changeName()
        try await namePictures(unnamed, named: "66-name-none", showing: ["Change name", "Save"])
    }

    func testRenamingAtTheLargestTextSize() async throws {
        let model = await renaming()
        try await pictures(
            of: RootView().environmentObject(model).environment(\.dynamicTypeSize, .accessibility5),
            named: "67-rename-large-text", showing: ["Rename", "Save"]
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
