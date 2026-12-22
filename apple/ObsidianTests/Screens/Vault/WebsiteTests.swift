import XCTest

@testable import Obsidian

final class WebsiteTests: XCTestCase {
    func testTheAddressSplitsAfterTheHost() {
        let site = Website("https://mail.example.com/login?next=1")
        XCTAssertEqual(site?.host, "mail.example.com")
        XCTAssertEqual(site?.rest, "/login?next=1")
        XCTAssertEqual(site?.url.absoluteString, "https://mail.example.com/login?next=1")
    }

    func testABareRootHasNoPath() {
        XCTAssertEqual(Website("https://example.com/")?.rest, "")
        XCTAssertEqual(Website("example.com")?.url.absoluteString, "https://example.com")
    }

    func testAnInsecureAddressShowsItsScheme() {
        XCTAssertEqual(Website("http://example.com/a")?.host, "http://example.com")
        XCTAssertEqual(Website("http://example.com/a")?.rest, "/a")
    }

    func testOnlyWebAddressesOpen() {
        XCTAssertNil(Website("javascript://example.com/%0aalert(1)"))
        XCTAssertNil(Website("file:///etc/hosts"))
        XCTAssertNil(Website("not a website"))
        XCTAssertNil(Website(""))
    }
}
