import ObsidianVault
import XCTest

@testable import Obsidian

final class PresentationTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_765_000_000)

    private func seconds(ago days: Double) -> UInt64 {
        UInt64(now.timeIntervalSince1970 - days * 86400)
    }

    func testRecencyGroupsFollowTheVaultList() {
        XCTAssertEqual(Recency.of(UInt64(now.timeIntervalSince1970), now: now), "Today")
        XCTAssertEqual(Recency.of(seconds(ago: 3), now: now), "Last 7 days")
        XCTAssertEqual(Recency.of(seconds(ago: 20), now: now), "Last 30 days")
        XCTAssertEqual(Recency.of(seconds(ago: 2000), now: now), "Older")
    }

    func testFieldLabelsMatchTheDesktopNames() {
        XCTAssertEqual(Messages.label(for: "url"), "Website")
        XCTAssertEqual(Messages.label(for: "totp"), "One-time code")
        XCTAssertEqual(Messages.label(for: "security-code"), "Security Code")
    }

    func testCopyMessageNamesTheClipboardDelay() {
        XCTAssertEqual(Int(Clipboard.clearAfter), 30)
        XCTAssertTrue(Messages.copied("Password").contains("30 seconds"))
    }

    func testAWrongPasswordReadsAsAPasswordProblem() {
        let text = Messages.describe(ObsidianError.WrongCredential, biometry: nil)
        XCTAssertTrue(text.contains("did not unlock"))
    }

    func testACancelledBiometricPromptNamesThePasswordFallback() {
        let text = Messages.describe(DeviceKeyError.Cancelled, biometry: .faceID)
        XCTAssertTrue(text.contains("Face ID"))
        XCTAssertTrue(text.contains("master password"))
    }

    func testADraftIsBuiltFromTheVisibleFieldsOnly() {
        let summary = ItemSummaryView(
            vaultId: "v",
            itemId: "i",
            kind: "login",
            title: "Example Mail",
            subtitle: "mara@example.com",
            host: "mail.example.com",
            favourite: false,
            updatedUnixSeconds: 1
        )
        let detail = ItemDetailView(
            summary: summary,
            fields: [
                ItemFieldView(name: "username", kind: "text", concealed: false, value: "mara@example.com"),
                ItemFieldView(name: "password", kind: "hidden", concealed: true, value: nil),
                ItemFieldView(name: "url", kind: "url", concealed: false, value: "https://mail.example.com"),
            ]
        )
        let draft = LoginDraft.from(detail)
        XCTAssertEqual(draft.itemId, "i")
        XCTAssertEqual(draft.title, "Example Mail")
        XCTAssertEqual(draft.username, "mara@example.com")
        XCTAssertEqual(draft.url, "https://mail.example.com")
        XCTAssertTrue(draft.password.isEmpty)
    }

    func testStrengthWordsMatchThePrototype() {
        XCTAssertEqual(Messages.strength(.weak), "Weak")
        XCTAssertEqual(Messages.strength(.fair), "Fair")
        XCTAssertEqual(Messages.strength(.strong), "Good")
        XCTAssertEqual(Messages.strength(.veryStrong), "Strong")
    }

    func testTheLastFourCheckIgnoresCaseHyphensAndTheLetterO() {
        let groups = ["ABCD", "EFGH", "JKMN", "PQRS", "TVWX", "YZ01", "2345", "6789"]
        let key = (groups + groups.prefix(6)).joined(separator: "-") + "-YZ0G"
        XCTAssertTrue(RecoveryKeyCheck.tail("YZ0G", matches: key))
        XCTAssertTrue(RecoveryKeyCheck.tail(" yz0g ", matches: key))
        XCTAssertTrue(RecoveryKeyCheck.tail("YZOG", matches: key))
        XCTAssertFalse(RecoveryKeyCheck.tail("YZ0", matches: key))
        XCTAssertFalse(RecoveryKeyCheck.tail("ABCD", matches: key))
    }

    func testTheCopyMessageOnlyClaimsWhatThePlatformDoes() {
        let text = Messages.copied("Password")
        #if os(iOS)
        XCTAssertTrue(text.contains("iOS clears it"))
        #else
        XCTAssertTrue(text.contains("while it runs"))
        #endif
    }
}
