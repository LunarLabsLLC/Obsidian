import ObsidianVault
import XCTest

@testable import Obsidian

final class VaultNavigationTests: XCTestCase {
    func testTheSidebarFollowsTheWindowWidthAndTheManualCollapse() {
        XCTAssertEqual(VaultSidebarMode.resolve(width: 799, collapsed: false), .drawer)
        XCTAssertEqual(VaultSidebarMode.resolve(width: 799, collapsed: true), .drawer)
        XCTAssertEqual(VaultSidebarMode.resolve(width: 800, collapsed: false), .rail)
        XCTAssertEqual(VaultSidebarMode.resolve(width: 1099, collapsed: false), .rail)
        XCTAssertEqual(VaultSidebarMode.resolve(width: 1100, collapsed: false), .expanded)
        XCTAssertEqual(VaultSidebarMode.resolve(width: 1100, collapsed: true), .rail)
    }

    func testTheListColumnMatchesTheDesignAndStaysInRange() {
        #if os(macOS)
        XCTAssertEqual(Size.listColumn(in: 1440), 416)
        XCTAssertEqual(Size.listColumn(in: 700), 300)
        XCTAssertEqual(Size.listColumn(in: 1440, dragged: 100), 300)
        XCTAssertEqual(Size.listColumn(in: 1440, dragged: 900), 420)
        #else
        XCTAssertEqual(Size.listColumn(in: 1180), 399)
        XCTAssertEqual(Size.listColumn(in: 820), 369)
        XCTAssertEqual(Size.listColumn(in: 600), 320)
        #endif
    }

    @MainActor
    func testScopeNamesComeFromTheCatalogEvenWhenSearchIsEmpty() async {
        let fake = FakeVault(created: true)
        fake.catalog.append(VaultView(id: "work", name: "Work", personal: false))
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        XCTAssertEqual(model.scope(for: model.selectedVaultId), .all)
        await model.selectVault("work")
        model.query = "missing"
        await model.refresh()
        XCTAssertTrue(model.items.isEmpty)
        XCTAssertEqual(model.scope(for: model.selectedVaultId).name, "Work")
        XCTAssertEqual(model.query, "missing")
    }

    @MainActor
    func testOnlyThePersonalVaultShowsTheHouse() async {
        let fake = FakeVault(created: true)
        fake.catalog.append(VaultView(id: "work", name: "Work", personal: false))
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        let personal = model.vaults.first { $0.personal }
        XCTAssertEqual(personal.map { model.glyph(for: $0.id) }, .vaultHome)
        XCTAssertEqual(model.glyph(for: "work"), .navVault)
    }
}
