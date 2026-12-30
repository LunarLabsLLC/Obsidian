import ObsidianVault
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class SeveralWebsitesTests: XCTestCase {
    private var websites: [ItemFieldView] {
        [
            ItemFieldView(name: "url", kind: "url", concealed: false, value: "https://harbour.example.com", id: "a"),
            ItemFieldView(name: "url", kind: "url", concealed: false, value: "https://orchard.example.com", id: "b"),
            ItemFieldView(name: "website-2", kind: "url", concealed: false, value: "https://quay.example.com", id: "c"),
        ]
    }
    private var codes: [ItemFieldView] {
        ["d", "e"].map { ItemFieldView(name: "code", kind: "hidden", concealed: true, value: nil, id: $0) }
    }

    private func openedLogin(_ fields: [ItemFieldView]) async throws -> (model: AppModel, detail: ItemView) {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        fake.extraFields = fields
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        await model.open(try XCTUnwrap(model.items.first))
        return (model, try XCTUnwrap(model.detail))
    }

    func testEveryWebsiteOpensItsOwnAddress() {
        XCTAssertEqual(
            websites.map { $0.website?.url.absoluteString },
            ["https://harbour.example.com", "https://orchard.example.com", "https://quay.example.com"]
        )
        let address = "https://harbour.example.com"
        XCTAssertNil(ItemFieldView(name: "url", kind: "hidden", concealed: true, value: address).website)
        XCTAssertNil(ItemFieldView(name: "url", kind: "url", concealed: true, value: address).website)
        XCTAssertEqual(ItemFieldView(name: "url", kind: "text", concealed: false, value: address).website?.host, "harbour.example.com")
        XCTAssertNil(ItemFieldView(name: "website", kind: "text", concealed: false, value: address).website)
    }

    func testCopyTakesTheFieldItStandsNextTo() async throws {
        let (model, detail) = try await openedLogin(websites)
        XCTAssertEqual(detail.fields.map(detail.key(of:)), ["username", "password", "a", "b", "website-2"])
        for field in detail.fields {
            await model.copy(field: detail.key(of: field), of: detail.summary, label: "Website")
            XCTAssertEqual(model.copied, detail.key(of: field))
        }
    }

    func testRevealShowsOnlyTheFieldItStandsNextTo() async throws {
        let (model, detail) = try await openedLogin(websites + codes)
        let second = try XCTUnwrap(detail.fields.last)
        await model.toggleReveal(field: detail.key(of: second), of: detail.summary)
        XCTAssertEqual(model.revealed, ["e": "e of item-1"])
        XCTAssertEqual(detail.fields.filter { model.revealed[detail.key(of: $0)] != nil }, [second])
    }

    func testAVisibleFieldNamedPasswordIsNotTheSavedPassword() async throws {
        let visible = ItemFieldView(name: "password", kind: "text", concealed: false, value: "hint", id: "f")
        let (_, detail) = try await openedLogin([visible])
        let password = try XCTUnwrap(detail.password)
        XCTAssertNotEqual(password, visible)
        XCTAssertNotEqual(detail.key(of: password), detail.key(of: visible))
    }

    #if os(iOS)
    func testTheDetailsShowEveryWebsiteOnce() async throws {
        let (model, _) = try await openedLogin(websites)
        let window = try await hostedWindow(
            RootView().environmentObject(model).environment(\.horizontalSizeClass, .compact)
        )
        window.makeKeyAndVisible()
        try await Task.sleep(for: .seconds(1.5))
        let screen = try recognizedText(in: snapshot(of: window, named: "several websites"))
        for host in ["harbour", "orchard", "quay"] {
            XCTAssertEqual(screen.filter { $0.contains("\(host).example.com") }.count, 1, "\(host) in \(screen)")
        }
    }
    #endif
}
