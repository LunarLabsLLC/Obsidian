import ObsidianVault
import XCTest

@testable import Obsidian

final class ItemArrangementTests: XCTestCase {
    private func item(_ title: String, kind: String = "login") -> ItemSummary {
        ItemSummary(
            vaultId: "v", itemId: title, kind: kind, title: title, subtitle: "", host: "", updatedUnixSeconds: 1
        )
    }

    private var items: [ItemSummary] {
        [item("Shop"), item("bank"), item("Staging", kind: "database"), item("Archive")]
    }

    func testRecentKeepsTheOrderOfTheVault() {
        XCTAssertEqual(ItemArrangement()(items).map(\.title), ["Shop", "bank", "Staging", "Archive"])
    }

    func testTitleOrderIgnoresCase() {
        let arrangement = ItemArrangement(order: .title)
        XCTAssertEqual(arrangement(items).map(\.title), ["Archive", "bank", "Shop", "Staging"])
    }

    func testTheFilterKeepsOneKind() {
        XCTAssertEqual(ItemArrangement(kind: "database")(items).map(\.title), ["Staging"])
        XCTAssertTrue(ItemArrangement(kind: "card")(items).isEmpty)
    }

    func testTheFilterOffersOnlyTheKindsInTheVault() {
        XCTAssertEqual(ItemArrangement.kinds(in: items), ["database", "login"])
    }
}
