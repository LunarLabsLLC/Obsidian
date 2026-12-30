import Combine
import ObsidianVault
import SwiftUI
import XCTest

#if os(macOS)
import AppKit
#endif

@testable import Obsidian

final class PresentationTests: XCTestCase {
    func testTheModifiedDayIsShort() {
        let noon = Calendar(identifier: .gregorian).date(
            from: DateComponents(timeZone: .current, year: 2026, month: 12, day: 2, hour: 12)
        )
        XCTAssertEqual(Recency.day(UInt64(noon?.timeIntervalSince1970 ?? 0)), "2026-12-02")
    }

    func testFieldLabelsMatchTheDesktopNames() {
        XCTAssertEqual(Messages.label(for: "url"), "Website")
        XCTAssertEqual(Messages.label(for: "totp"), "One-time code")
        XCTAssertEqual(Messages.label(for: "security-code"), "Security Code")
    }

    func testKindLabelsMatchTheDesktopNames() {
        XCTAssertEqual(Messages.kind("login"), "Login")
        XCTAssertEqual(Messages.kind("note"), "Secure note")
        XCTAssertEqual(Messages.kind("license"), "Software licence")
        XCTAssertEqual(Messages.kind("something-new"), "Custom item")
    }

    func testTheMacPasteboardTakesTheCopyAndMarksItConcealed() throws {
        #if !os(macOS)
        throw XCTSkip("the concealed-type marker and the host scope are macOS only")
        #else
        let secret = "a long mail password"
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        Clipboard.copy(secret)
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), secret)
        XCTAssertEqual(NSPasteboard.general.string(forType: concealed), secret)
        NSPasteboard.general.clearContents()
        #endif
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
        let summary = ItemSummary(
            vaultId: "v",
            itemId: "i",
            kind: "login",
            title: "Example Mail",
            subtitle: "mara@example.com",
            host: "mail.example.com",
            updatedUnixSeconds: 1
        )
        let detail = ItemView(
            summary: summary,
            fields: [
                ItemFieldView(name: "username", kind: "text", concealed: false, value: "mara@example.com"),
                ItemFieldView(name: "password", kind: "hidden", concealed: true, value: nil),
                ItemFieldView(name: "url", kind: "url", concealed: false, value: "https://mail.example.com"),
                ItemFieldView(name: "url", kind: "url", concealed: false, value: "https://second.example.com"),
            ]
        )
        let draft = LoginDraft.from(detail)
        XCTAssertEqual(draft.itemId, "i")
        XCTAssertEqual(draft.title, "Example Mail")
        XCTAssertEqual(draft.username, "mara@example.com")
        XCTAssertEqual(draft.url, "https://mail.example.com")
        XCTAssertTrue(draft.password.isEmpty)
        XCTAssertEqual(draft.passwordField, LoginDraft.savedDots)
        XCTAssertEqual(draft.passwordField.count, 12)

        let bare = LoginDraft.from(ItemView(summary: summary, fields: []))
        XCTAssertEqual(bare.passwordField, "")
        XCTAssertFalse(bare.keepsPassword)
        XCTAssertFalse(bare.removesPassword)
    }

    func testDotsAreNeverPartOfATypedPassword() {
        let summary = ItemSummary(
            vaultId: "v", itemId: "i", kind: "login", title: "Example Mail", subtitle: "", host: nil, updatedUnixSeconds: 1
        )
        let password = ItemFieldView(name: "password", kind: "hidden", concealed: true, value: nil)
        let opened = LoginDraft.from(ItemView(summary: summary, fields: [password]))
        let dots = LoginDraft.savedDots
        let some = String(dots.dropLast())
        let cases: [([String], String)] = [
            (["\(dots)n", "\(dots)new"], "new"),
            (["n\(dots)", "new"], "new"),
            (["\(some)•new•\(some)"], "•new•"),
            ([some], ""),
        ]
        for (typed, expected) in cases {
            var draft = opened
            for text in typed { draft.passwordField = text }
            XCTAssertEqual(draft.passwordField, expected)
            XCTAssertEqual(draft.password, expected)
            XCTAssertEqual(draft.removesPassword, expected.isEmpty)
        }
        var untouched = opened
        untouched.passwordField = dots
        XCTAssertEqual(untouched, opened)
    }

    @MainActor
    func testPrintingNeverShowsASecret() {
        let secret = "marker"
        var draft = LoginDraft(vaultId: "vault")
        draft.password = secret
        var backup = BackupOpen()
        backup.key = secret
        let model = AppModel(session: FakeVault(), watchDeviceLock: false, biometry: nil)
        model.phase = .recoveryKey(secret)
        model.editing = draft
        var announced = 0
        let watching = model.objectWillChange.sink { announced += 1 }
        model.revealed = ["password": secret]
        XCTAssertEqual(announced, 1)
        watching.cancel()
        let field = ItemFieldView(name: "note", kind: "multiline", concealed: false, value: secret)
        let summary = ItemSummary(
            vaultId: "", itemId: "", kind: "login", title: "", subtitle: "", host: nil, updatedUnixSeconds: 1
        )
        let typed = Binding.constant(secret)
        let focused = Binding.constant(false)
        var values: [Any] = [
            draft, AppModel.Phase.recoveryKey(secret), backup, model,
            UnlockScreen(), CreateVaultScreen(), NewPasswordScreen(), RecoveryKeyScreen(recoveryKey: secret),
            NewPasswordFields(label: "", password: typed, repeated: typed, submit: {}),
            RecoveryKeyField(text: typed, focused: focused, submit: {}),
            SecretField(label: "", text: typed), SecretInput(label: "", text: typed, revealed: true),
            PlainField(label: "", text: typed),
            ValueRow(label: "", value: Text(""), revealed: secret) { EmptyView() },
            LoginInput(
                vaultId: "", itemId: nil, title: "", username: "", password: Data(secret.utf8), website: "", note: secret
            ),
            OpenedLogin(title: "", username: "", website: "", note: secret), field,
            ItemView(summary: summary, fields: [field]), AccountCreated(accountId: "", secretKey: Data(secret.utf8)),
        ]
        #if os(iOS)
        let key = RecoveryKeyTextView(text: typed, focused: focused, size: 1, color: .black, hint: "", submit: {})
        let password = FocusedSecretTextField(
            text: typed, focused: focused, label: "", prompt: nil,
            promptFont: .systemFont(ofSize: 1), promptTracking: 0, revealed: true, submit: nil
        )
        values += [
            key, key.makeCoordinator(), password, password.makeCoordinator(), VaultSettingsScreen(back: {}),
        ] as [Any]
        #else
        values.append(VaultSettingsScreen())
        #endif
        for value in values {
            var dumped = ""
            dump(value, to: &dumped)
            for printed in [String(describing: value), String(reflecting: value), dumped] {
                XCTAssertFalse(printed.contains(secret), "\(type(of: value))")
            }
            if value is any PrintsNoSecrets {
                XCTAssertTrue(Mirror(reflecting: value).children.isEmpty, "\(type(of: value))")
            }
        }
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

    func testThePrivacyCoverHidesVaultContentsButNotThePasswordScreens() throws {
        #if !os(iOS)
        throw XCTSkip("macOS is covered by its own test")
        #else
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .open, scene: .active))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .open, scene: .inactive))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .recoveryKey("key"), scene: .inactive))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .locked, scene: .inactive))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .locked, enteringKey: true, scene: .inactive))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .newPassword, scene: .inactive))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .newPassword, scene: .background))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .creating, scene: .inactive))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .welcome, scene: .inactive))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .locked, scene: .background))
        XCTAssertTrue(PrivacyCoverRule.covers(phase: .creating, scene: .background))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .welcome, scene: .background))
        #endif
    }

    func testTheMacNeverCoversAWindowThatLostFocus() throws {
        #if os(iOS)
        throw XCTSkip("iOS is covered by its own test")
        #else
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .open, scene: .inactive))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .open, scene: .background))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .recoveryKey("key"), scene: .inactive))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: .locked, scene: .inactive))
        #endif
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
