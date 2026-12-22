import XCTest

@testable import Obsidian

final class ItemTileTests: XCTestCase {
    func testTheToneFollowsTheHostThenTheTitleAndMatchesTheOtherApps() {
        let titles = ["Example Mail", "Git Forge", "Example Bank", "Homelab", "Zürich", "", "🔑 Keys"]
        XCTAssertEqual(titles.map { LoginTone.index(host: nil, title: $0) }, [1, 1, 2, 2, 2, 0, 3])
        XCTAssertEqual(LoginTone.index(host: "GIT forge", title: "Homelab"), LoginTone.index(host: nil, title: "Git Forge"))
        XCTAssertEqual(LoginTone.index(host: "", title: "Homelab"), LoginTone.index(host: nil, title: "Homelab"))
    }
}
