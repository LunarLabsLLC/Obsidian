#if os(macOS)
import AppKit
import ObsidianVault
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class MacTourTests: XCTestCase {
    private let password = "long master password"

    func testScreenshotTour() async throws {
        guard let path = ProcessInfo.processInfo.environment["OBSIDIAN_SHOTS"] else {
            throw XCTSkip("the Mac screens are captured by the screenshot tour only")
        }
        for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            let folder = URL(fileURLWithPath: path).appendingPathComponent("mac-\(scheme)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try await tour(into: folder, appearance: appearance)
        }
    }

    private func tour(into folder: URL, appearance: NSAppearance.Name) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let session = try VaultSession(directory: directory, service: "gg.scala.obsidian.tour")
        let model = AppModel(session: session, watchDeviceLock: false, biometry: nil)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1440, height: 860),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.appearance = NSAppearance(named: appearance)
        window.contentView = NSHostingView(rootView: RootView().environmentObject(model))
        window.orderFrontRegardless()
        defer {
            model.lock()
            window.close()
            try? FileManager.default.removeItem(at: directory)
        }

        try await shot("01-onboarding", of: window, into: folder)
        await model.createVault(password: password, withBiometrics: false)
        await model.finishRecoveryKey()
        model.lock()
        try chooseIconsAndName(in: directory)
        await model.unlock(password: password)
        XCTAssertEqual(model.accountName, "Mara Demo")
        for (title, username, website) in [
            ("Example Mail", "mara@example.com", "https://mail.example.com"),
            ("Git Forge", "mara", "https://git.example.org"),
            ("Calder Works", "mara", "https://calder.example.org"),
        ] {
            model.newLogin()
            model.editing?.title = title
            model.editing?.username = username
            model.editing?.password = "a long sample password"
            model.editing?.url = website
            await model.save(try XCTUnwrap(model.editing))
        }
        model.toast = nil
        try await shot("02-vault", of: window, into: folder)
        await model.open(try XCTUnwrap(model.items.first { $0.title == "Example Mail" }))
        try await shot("03-item", of: window, into: folder)
        let item = try XCTUnwrap(model.detail)
        await model.copy(
            field: try XCTUnwrap(item.password).name, of: item.summary, label: "Password", quietly: true
        )
        try await shot("04-copied", of: window, into: folder)
        model.editSelected()
        try await shot("05-editor", of: window, into: folder)
        model.generatePassword()
        try await shot("06-generator", of: window, into: folder)
        model.leaveEditor()
        let settings = try XCTUnwrap(element("vault-settings", in: window), "no Settings button in the window")
        XCTAssertTrue(settings.accessibilityPerformPress(), "Settings did not take the press")
        try await shot("07-settings", of: window, into: folder)
        model.lock()
        try await shot("08-unlock", of: window, into: folder)
        try Data(builtInServerUrl().utf8).write(to: directory.appendingPathComponent("server"))
        model.lock()
        try await shot("09-unlock-moonstead", of: window, into: folder)
    }

    private func chooseIconsAndName(in directory: URL) throws {
        let store = ObsidianStore(path: directory.appendingPathComponent("vault.sqlite").path)
        try store.unlock(credential: .password(password: Data(password.utf8)))
        defer { store.lock() }
        let choices: [(String, VaultIcon)] = [
            ("Example Works", .briefcase), ("Household", .people), ("Homelab", .server), ("Travel", .plane),
        ]
        for (name, icon) in choices {
            try store.editVault(vaultId: store.createVault(name: name, transport: nil), name: name, icon: icon)
        }
        try store.setAccountName(name: "Mara Demo")
    }

    private func element(_ identifier: String, in parent: NSAccessibilityProtocol) -> NSAccessibilityProtocol? {
        if parent.accessibilityIdentifier() == identifier { return parent }
        for case let child as NSAccessibilityProtocol in parent.accessibilityChildren() ?? [] {
            if let found = element(identifier, in: child) { return found }
        }
        return nil
    }

    private func shot(_ name: String, of window: NSWindow, into folder: URL) async throws {
        try await Task.sleep(for: .milliseconds(800))
        let frame = try XCTUnwrap(window.contentView?.superview)
        let bitmap = try XCTUnwrap(frame.bitmapImageRepForCachingDisplay(in: frame.bounds))
        frame.cacheDisplay(in: frame.bounds, to: bitmap)
        let png = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: folder.appendingPathComponent("\(name).png"))
    }
}
#endif
