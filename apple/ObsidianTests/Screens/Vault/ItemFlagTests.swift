#if os(iOS)
import ObsidianVault
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class ItemFlagTests: XCTestCase {
    private let password = "long master password"

    private func openedVault(_ fake: FakeVault) async -> AppModel {
        fake.seed(["Example Mail", "Shop Example", "Calder Works"])
        fake.flagged = [flag("item-1", .reused), flag("item-2", .breached)]
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: password)
        return model
    }

    private func flag(_ itemId: String, _ check: SecurityCheck) -> FlaggedItemView {
        FlaggedItemView(vaultId: "vault-1", itemId: itemId, check: check)
    }

    private func settle(until done: () -> Bool, line: UInt = #line) async throws {
        for _ in 0..<500 where !done() {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(done(), "the labels did not settle", line: line)
    }

    func testTheListReadsItsLabelsAndFollowsAChange() async throws {
        let fake = FakeVault(created: true)
        let model = await openedVault(fake)
        try await settle { model.flags == [["vault-1", "item-1"]: .reused, ["vault-1", "item-2"]: .breached] }

        fake.flagged = [flag("item-2", .reused)]
        await model.refresh()
        try await settle { model.flags == [["vault-1", "item-2"]: .reused] }

        fake.flagFailure = .InvalidInput
        await model.refresh()
        try await settle { model.flags.isEmpty }
        XCTAssertNil(model.toast, "a failed label read was announced")
    }

    func testQuickChangesReadTheLabelsOnlyOnceMore() async throws {
        let fake = FakeVault(created: true)
        let gate = DispatchSemaphore(value: 0)
        fake.duringFlags = { gate.wait() }
        let model = await openedVault(fake)
        try await settle { fake.flagReads == 1 }

        for query in ["e", "ex", "exa", "exam", "examp", "example"] {
            model.query = query
            await model.refresh()
        }
        XCTAssertEqual(fake.flagReads, 1)
        XCTAssertTrue(model.flags.isEmpty)

        gate.signal()
        gate.signal()
        try await settle { model.flags.count == 2 }
        XCTAssertEqual(fake.flagReads, 2)
    }

    func testALockClearsTheLabelsAndDropsALateRead() async throws {
        let fake = FakeVault(created: true)
        let model = await openedVault(fake)
        try await settle { model.flags.count == 2 }

        let gate = DispatchSemaphore(value: 0)
        fake.duringFlags = { gate.wait() }
        await model.refresh()
        try await settle { fake.flagReads == 2 }
        model.lock()
        XCTAssertTrue(model.flags.isEmpty)

        gate.signal()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(model.flags.isEmpty, "a read from before the lock brought labels back")

        fake.duringFlags = nil
        await model.unlock(password: password)
        try await settle { model.flags.count == 2 }
    }

    func testTheRowShowsItsLabel() async throws {
        let fake = FakeVault(created: true)
        let model = await openedVault(fake)
        try await settle { model.flags.count == 2 }
        let window = try await hostedWindow(
            RootView().environmentObject(model).environment(\.horizontalSizeClass, .compact)
        )
        window.makeKeyAndVisible()
        try await Task.sleep(for: .seconds(1.5))
        let screen = try recognizedText(in: snapshot(of: window, named: "labels"))
        for text in ["Reused", "Breached"] {
            XCTAssertEqual(screen.filter { $0.contains(text) }.count, 1, "\(text) in \(screen)")
        }
    }

    func testRowsKeepTheHeightsOfTheDesign() async throws {
        let fake = FakeVault(created: true)
        let model = await openedVault(fake)
        let item = try XCTUnwrap(model.items.first)
        XCTAssertEqual(height(of: ItemRow(item: item)), 71, accuracy: 0.5)
        XCTAssertEqual(height(of: ItemRow(item: item, flag: .reused)), 91, accuracy: 1.5)
        XCTAssertEqual(
            height(of: SettingRow(glyph: .actionLock, title: "Lock vault") { EmptyView() }), 55, accuracy: 0.5
        )
        XCTAssertEqual(
            height(of: SettingRow(glyph: .navBackup, title: "Encrypted backup", detail: "One line") { EmptyView() }),
            70,
            accuracy: 2
        )
    }

    func testTheSwitchKeepsItsWidthAndATouchTarget() {
        let toggle = Toggle("Digits", isOn: .constant(true)).labelsHidden().toggleStyle(SwitchStyle())
        XCTAssertEqual(size(of: toggle), CGSize(width: 48, height: Size.touch))
    }

    private func height(of view: some View) -> CGFloat {
        size(of: view).height
    }

    private func size(of view: some View) -> CGSize {
        UIHostingController(rootView: view.environment(\.dynamicTypeSize, .large))
            .sizeThatFits(in: CGSize(width: 353, height: 1000))
    }
}
#endif
