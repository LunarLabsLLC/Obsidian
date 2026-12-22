import ObsidianVault
import XCTest

@testable import Obsidian

final class VaultNavigationTests: XCTestCase {
    private func mode(
        _ width: CGFloat, _ height: CGFloat, tablet: Bool = false,
        compact: Bool = false, collapsed: Bool = false, vaultCount: Int = 2
    ) -> VaultSidebarMode {
        VaultSidebarMode.resolve(
            size: CGSize(width: width, height: height), tablet: tablet,
            compact: compact, collapsed: collapsed, vaultCount: vaultCount
        )
    }

    func testSingleVaultKeepsTheExistingNavigation() {
        XCTAssertEqual(mode(1440, 900, vaultCount: 0), .hidden)
        XCTAssertEqual(mode(1440, 900, vaultCount: 1), .hidden)
        XCTAssertEqual(mode(820, 1180, tablet: true, vaultCount: 1), .hidden)
    }

    func testMacRailAtTheDefaultWindowSizeAndManualCollapse() {
        XCTAssertEqual(mode(799, 680), .drawer)
        XCTAssertEqual(mode(800, 680), .rail)
        XCTAssertEqual(mode(980, 680), .rail)
        XCTAssertEqual(mode(1100, 680), .expanded)
        XCTAssertEqual(mode(1100, 680, collapsed: true), .rail)
        XCTAssertEqual(Size.sidebarRail, 56)
    }

    func testTabletDrawerTakesPriorityOverCollapse() {
        XCTAssertEqual(mode(1180, 820, tablet: true), .expanded)
        XCTAssertEqual(mode(1180, 820, tablet: true, collapsed: true), .rail)
        XCTAssertEqual(mode(820, 1180, tablet: true, collapsed: true), .drawer)
        XCTAssertEqual(mode(1024, 768, tablet: true), .drawer)
        XCTAssertEqual(mode(1180, 820, tablet: true, compact: true), .drawer)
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
}
