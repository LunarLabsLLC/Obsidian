import XCTest

@testable import Obsidian

final class ItemTileTests: XCTestCase {
    func testTheToneFollowsTheHostThenTheTitleAndMatchesTheOtherApps() {
        let titles = ["Example Mail", "Git Forge", "Example Bank", "Homelab", "Zürich", "", "🔑 Keys"]
        XCTAssertEqual(titles.map { LoginTone.index(host: nil, title: $0) }, [1, 1, 2, 2, 2, 0, 3])
        XCTAssertEqual(LoginTone.index(host: "GIT forge", title: "Homelab"), LoginTone.index(host: nil, title: "Git Forge"))
        XCTAssertEqual(LoginTone.index(host: "", title: "Homelab"), LoginTone.index(host: nil, title: "Homelab"))
    }

    func testAKnownHostGetsItsPictureAndAnyOtherKeepsItsLetter() {
        let hosts = ["mail.example.com", "GitHub.com", "my-shop.example", "first.examplebank.com", "work.example", "tv.example"]
        XCTAssertEqual(hosts.map { LoginPicture.matching(host: $0) }, LoginPicture.allCases)
        for host in [nil, "", "example.com", "mailbox.example", "bankruptcy.example"] {
            XCTAssertNil(LoginPicture.matching(host: host))
        }
        #if os(iOS)
        for picture in LoginPicture.allCases {
            XCTAssertNotNil(UIImage(named: picture.asset))
        }
        #endif
    }
}
