import Darwin
import XCTest

#if os(iOS)
import UIKit
#endif

final class ObsidianUITests: XCTestCase {
    private let clipboardSeconds: TimeInterval = 30
    private var app: XCUIApplication!
    private let password = "long master password"

    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    override func tearDown() {
        guard let failures = testRun?.failureCount, failures > 0 else { return }
        Tour(app: app, scheme: "failed").screen("failed-\(name.filter { $0.isLetter })")
        print(app.debugDescription)
    }

    private func notify<Call>(_ symbol: String, as type: Call.Type) -> Call {
        unsafeBitCast(dlsym(UnsafeMutableRawPointer(bitPattern: -2), symbol), to: type)
    }

    private func post(_ name: String) {
        _ = notify("notify_post", as: (@convention(c) (UnsafePointer<CChar>) -> UInt32).self)(name)
    }

    private func enrolFace(_ enrolled: Bool) {
        typealias Register = @convention(c) (UnsafePointer<CChar>, UnsafeMutablePointer<Int32>) -> UInt32
        let name = "com.apple.BiometricKit.enrollmentChanged"
        var token: Int32 = 0
        XCTAssertEqual(notify("notify_register_check", as: Register.self)(name, &token), 0)
        let set = notify("notify_set_state", as: (@convention(c) (Int32, UInt64) -> UInt32).self)
        XCTAssertEqual(set(token, enrolled ? 1 : 0), 0)
        post(name)
    }

    private func diagnosis() -> String {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let error = app.staticTexts["unlock-error"].firstMatch
        let save = app.buttons["set-password"].firstMatch
        return [
            error.exists ? error.label : "no error shown",
            save.exists ? "save button reads \(save.label)" : "no save button",
            unchangedPassword.exists ? unchangedPassword.label : "no refused save",
            app.buttons["new-login"].firstMatch.exists ? "vault list open" : "no vault list",
            app.buttons["unlock"].firstMatch.exists ? "unlock screen up" : "no unlock screen",
            springboard.alerts.firstMatch.exists ? springboard.alerts.firstMatch.label : "no system sheet",
        ].joined(separator: " / ")
    }

    private func matchFace() {
        post("com.apple.BiometricKit_Sim.pearl.match")
    }

    private var unchangedPassword: XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Your master password was not changed'")).firstMatch
    }

    private func refuseFace() {
        let saving = app.buttons.matching(
            NSPredicate(format: "identifier == 'set-password' AND label == 'Saving'")
        ).firstMatch
        if !saving.waitForExistence(timeout: 20), unchangedPassword.exists {
            XCTContext.runActivity(named: "refused before Face ID was used: \(diagnosis())") { _ in tap("set-password") }
        }
        XCTAssertTrue(saving.waitForExistence(timeout: 20), "the save did not start: \(diagnosis())")
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let cancel = springboard.buttons["Cancel"].firstMatch
        for _ in 0..<5 {
            post("com.apple.BiometricKit_Sim.pearl.nomatch")
            sleep(2)
            if cancel.exists {
                cancel.tap()
                return
            }
        }
        XCTFail("no way to cancel Face ID: \(diagnosis()) / \(springboard.debugDescription)")
    }

    private func assertButtonsLeaveRoomForTheValue() {
        #if os(iOS)
        let value = app.staticTexts["mara@example.com"].firstMatch.frame
        let button = app.buttons["copy-username"].firstMatch.frame
        if UIScreen.main.traitCollection.preferredContentSizeCategory.isAccessibilityCategory {
            XCTAssertGreaterThanOrEqual(button.minY, value.maxY, "the buttons sit beside the value")
        } else {
            XCTAssertGreaterThanOrEqual(button.minX, value.maxX, "the buttons left the value's row")
        }
        XCTAssertGreaterThanOrEqual(button.height, 44 - 0.001)
        #endif
    }

    private func launch(_ arguments: [String] = []) {
        app.launchArguments = ["-obsidian-ui-test"] + arguments
        app.launch()
    }

    private var searchField: XCUIElement {
        app.descendants(matching: .any)["vault-search"].firstMatch
    }

    private func tap(_ identifier: String, timeout: TimeInterval = 20) {
        let button = app.buttons[identifier].firstMatch
        XCTAssertTrue(button.waitForExistence(timeout: timeout), "no button \(identifier)")
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline, !button.isEnabled {
            usleep(200_000)
        }
        XCTAssertTrue(button.isEnabled, "\(identifier) stayed disabled: \(diagnosis())")
        button.tap()
    }

    private func type(_ text: String, intoSecure label: String) {
        write(text, into: app.secureTextFields[label].firstMatch, named: label)
    }

    private func type(_ text: String, into label: String) {
        write(text, into: app.textFields[label].firstMatch, named: label)
    }

    private func write(_ text: String, into field: XCUIElement, named label: String) {
        XCTAssertTrue(field.waitForExistence(timeout: 10), "no field \(label)")
        for attempt in 0..<3 {
            if !field.isHittable || attempt > 0 { app.swipeUp() }
            field.tap()
            if field.value(forKey: "hasKeyboardFocus") as? Bool == true { break }
            XCTAssertNotEqual(attempt, 2, "\(label) never took keyboard focus")
        }
        field.typeText(text)
    }

    private func backToList() {
        let lock = app.buttons["lock"].firstMatch
        for _ in 0..<3 where !lock.exists {
            let own = app.buttons["back"].firstMatch
            let back = own.exists ? own : app.navigationBars.buttons.element(boundBy: 0)
            if back.exists, back.isHittable { back.tap() }
            _ = lock.waitForExistence(timeout: 5)
        }
        XCTAssertTrue(lock.exists, "did not return to the vault list")
    }

    private func choose(_ item: String) {
        tap("vault-menu")
        let choice = app.buttons[item].firstMatch
        XCTAssertTrue(choice.waitForExistence(timeout: 10), "the vault menu has no \(item)")
        choice.tap()
    }

    private func openSettings() {
        #if os(iOS)
        choose("Settings")
        XCTAssertTrue(app.buttons["lock-vault"].firstMatch.waitForExistence(timeout: 10), "Settings did not open")
        #else
        tap("vault-settings")
        #endif
    }

    @discardableResult
    private func createVault(biometrics: Bool) -> String {
        launch(["-obsidian-reset"])
        tap("create-vault")
        type(password, intoSecure: "Master password")
        type(password, intoSecure: "Repeat master password")
        let toggle = app.switches["use-biometry"].firstMatch
        if toggle.exists, (toggle.value as? String == "1") != biometrics {
            toggle.tap()
            XCTAssertEqual(toggle.value as? String == "1", biometrics, "the Face ID switch did not move")
        }
        tap("create")
        let key = confirmRecoveryKey()
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 20), "vault list did not open")
        return key
    }

    private var keyField: XCUIElement {
        app.descendants(matching: .any)["recovery-key-field"].firstMatch
    }

    private func eraseKey() {
        if keyField.value(forKey: "hasKeyboardFocus") as? Bool != true {
            app.swipeDown()
            keyField.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.1)).tap()
        }
        for _ in 0..<3 where !symbols(keyField.value as? String ?? "").isEmpty {
            keyField.typeKey("a", modifierFlags: .command)
            keyField.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 72))
        }
        XCTAssertEqual(symbols(keyField.value as? String ?? ""), "", "the key was not erased")
    }

    private func symbols(_ key: String) -> String {
        key.filter { $0.isLetter || $0.isNumber }
    }

    private func altered(_ key: String, at offset: Int) -> String {
        var symbols = Array(symbols(key))
        symbols[offset] = symbols[offset] == "7" ? "8" : "7"
        return String(symbols)
    }

    private func assertReadable(_ text: String, error identifier: String = "unlock-error", above button: String) {
        let error = app.staticTexts[identifier].firstMatch
        XCTAssertTrue(error.waitForExistence(timeout: 30), "no unlock error")
        XCTAssertTrue(error.label.contains(text), "wrong error: \(error.label)")
        Thread.sleep(forTimeInterval: 0.8)
        XCTAssertLessThanOrEqual(
            error.frame.maxY,
            app.buttons[button].firstMatch.frame.minY,
            "the action bar covers the error"
        )
    }

    @discardableResult
    private func confirmRecoveryKey() -> String {
        let key = app.descendants(matching: .any)["recovery-key"].firstMatch
        XCTAssertTrue(key.waitForExistence(timeout: 60), "no recovery key")
        let shown = key.label
        tap("key-saved")
        XCTAssertTrue(key.waitForNonExistence(timeout: 10), "the key stayed on screen while it was checked")
        tap("show-key")
        XCTAssertTrue(key.waitForExistence(timeout: 10), "the key could not be shown again")
        XCTAssertEqual(key.label, shown)
        tap("key-saved")
        type("wrong", into: "Last four characters of the Recovery Key")
        tap("confirm-key")
        XCTAssertTrue(
            app.staticTexts["key-tail-error"].waitForExistence(timeout: 5),
            "a wrong last four was accepted"
        )
        let field = app.textFields["Last four characters of the Recovery Key"].firstMatch
        field.tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 8))
        field.typeText(String(symbols(shown).suffix(4)))
        tap("confirm-key")
        return shown
    }

    private func addLogin(title: String, username: String, secret: String? = nil, website: String) {
        let first = app.buttons["new-login-empty"].firstMatch
        tap(first.exists ? "new-login-empty" : "new-login")
        type(title, into: "Title")
        type(username, into: "Username")
        if let secret { type(secret, intoSecure: "Password") }
        type(website, into: "Website")
        tap("save-login")
        XCTAssertTrue(app.staticTexts[title].firstMatch.waitForExistence(timeout: 20), "\(title) was not saved")
    }

    func testCreateAddCopyLockAndUnlock() {
        createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )

        let row = app.buttons["item-Example Mail"].firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 10))
        if !app.buttons["copy-password"].exists {
            row.tap()
        }
        XCTAssertTrue(app.buttons["copy-password"].waitForExistence(timeout: 10))
        app.buttons["copy-password"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["toast"].firstMatch.waitForExistence(timeout: 10))

        app.buttons["reveal-password"].tap()
        XCTAssertTrue(app.staticTexts["a long mail password"].waitForExistence(timeout: 10))

        backToList()
        XCTAssertFalse(app.buttons["new-login-empty"].exists)
        let lock = app.buttons["lock"].firstMatch.frame
        let newLogin = app.buttons["new-login"].firstMatch.frame
        XCTAssertFalse(lock.insetBy(dx: -44, dy: -44).intersects(newLogin), "Lock sits beside New login")
        app.buttons["lock"].firstMatch.tap()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 10), "lock did not show the unlock screen")
        XCTAssertFalse(app.buttons["item-Example Mail"].exists)

        type(password, intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(app.buttons["item-Example Mail"].waitForExistence(timeout: 60), "password unlock failed")
    }

    #if os(iOS)
    func testTogglingTheMasterPasswordKeepsTheUnlockStageStable() {
        createVault(biometrics: false)
        tap("lock")

        let label = "Master password"
        let keyboard = app.keyboards.element
        let wordmark = app.descendants(matching: .any)["Unlock Obsidian"].firstMatch
        type(password, intoSecure: label)
        XCTAssertTrue(keyboard.waitForExistence(timeout: 5), "the software keyboard did not open")
        XCTAssertTrue(wordmark.exists, "the unlock wordmark was missing with the keyboard open")
        let baseline = wordmark.frame
        XCTAssertFalse(baseline.isEmpty, "the unlock wordmark has no accessibility frame")
        let fieldHeight = app.secureTextFields[label].firstMatch.frame.height
        XCTAssertGreaterThan(fieldHeight, 0, "the password field has no accessibility frame")
        XCTAssertLessThan(fieldHeight, 100, "the password field stretches vertically")
        Tour(app: app, scheme: "native").screen("unlock-with-software-keyboard")

        func assertStageStayedStill(after button: String, field: XCUIElement) {
            XCTAssertTrue(field.waitForExistence(timeout: 5), "\(button) did not switch the password field")
            XCTAssertEqual(field.value(forKey: "hasKeyboardFocus") as? Bool, true, "\(button) lost password focus")
            XCTAssertTrue(keyboard.exists, "\(button) dismissed the software keyboard")
            XCTAssertEqual(field.frame.height, fieldHeight, accuracy: 1, "\(button) resized the password field")
            XCTAssertTrue(wordmark.exists, "\(button) hid the unlock wordmark")
            let frame = wordmark.frame
            XCTAssertFalse(frame.isEmpty, "\(button) left the unlock wordmark without a frame")
            XCTAssertEqual(frame.minX, baseline.minX, accuracy: 1, "\(button) moved the unlock wordmark horizontally")
            XCTAssertEqual(frame.minY, baseline.minY, accuracy: 1, "\(button) moved the unlock wordmark vertically")
        }

        let revealed = app.textFields[label].firstMatch
        tap("Show master password")
        assertStageStayedStill(after: "Show master password", field: revealed)
        XCTAssertEqual(revealed.value as? String, password)

        tap("Hide master password")
        assertStageStayedStill(after: "Hide master password", field: app.secureTextFields[label].firstMatch)
        XCTAssertFalse(revealed.exists, "the plain password field stayed visible")

        tap("unlock")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60), "the password no longer unlocked the vault")
    }
    #endif

    func testSearchAndEditKeepTheSavedPassword() {
        createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        addLogin(
            title: "Calder Works",
            username: "mara",
            secret: "another long password",
            website: "https://calder.example.org"
        )

        let search = searchField
        XCTAssertTrue(search.waitForExistence(timeout: 10))
        search.tap()
        search.typeText("calder")
        XCTAssertTrue(app.buttons["item-Calder Works"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["item-Example Mail"].exists)

        app.buttons["item-Calder Works"].firstMatch.tap()
        XCTAssertTrue(app.buttons["edit-login"].waitForExistence(timeout: 10))
        app.buttons["edit-login"].tap()
        let website = app.textFields["Website"].firstMatch
        XCTAssertTrue(website.waitForExistence(timeout: 10))
        XCTAssertEqual(app.secureTextFields["Password"].firstMatch.value as? String, "Saved")
        tap("Show password")
        let shown = app.textFields["Password"].firstMatch
        XCTAssertTrue(shown.waitForExistence(timeout: 10), "the saved password was not shown")
        XCTAssertEqual(shown.value as? String, "another long password")
        tap("Hide password")
        XCTAssertTrue(app.secureTextFields["Password"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertEqual(app.secureTextFields["Password"].firstMatch.value as? String, "Saved")
        website.tap()
        website.typeText("/sign-in")
        tap("save-login")

        XCTAssertTrue(app.buttons["reveal-password"].waitForExistence(timeout: 20))
        app.buttons["reveal-password"].tap()
        XCTAssertTrue(app.staticTexts["another long password"].waitForExistence(timeout: 10))
    }

    func testBiometricUnlockAfterLock() throws {
        #if !os(iOS)
        throw XCTSkip("the biometric flow is driven by the iOS Simulator only")
        #else
        createVault(biometrics: true)
        if app.descendants(matching: .any)["toast"].firstMatch.exists {
            throw XCTSkip("this simulator refused the biometric unlock key")
        }
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        backToList()
        app.buttons["lock"].firstMatch.tap()
        let biometry = app.buttons["unlock-biometry"]
        guard biometry.waitForExistence(timeout: 10) else {
            throw XCTSkip("this simulator did not enrol a biometric unlock key")
        }
        let row = app.buttons["item-Example Mail"]
        for attempt in 0..<4 where !row.exists {
            if attempt > 0 {
                app.terminate()
                launch()
                _ = biometry.waitForExistence(timeout: 15)
            }
            for _ in 0..<5 where !row.exists {
                matchFace()
                if row.waitForExistence(timeout: 1) { break }
                if biometry.exists, biometry.isHittable { biometry.tap() }
            }
        }
        XCTAssertTrue(row.waitForExistence(timeout: 5), "biometric unlock failed: \(diagnosis())")
        #endif
    }

    func testTheRecoveryKeyOpensTheVaultAndSetsANewPassword() {
        let key = createVault(biometrics: false)
        app.buttons["lock"].firstMatch.tap()
        tap("use-recovery-key")
        XCTAssertFalse(app.secureTextFields["Master password"].exists)
        write("abcd", into: keyField, named: "Recovery Key")
        tap("use-password")
        let passwordField = app.secureTextFields["Master password"].firstMatch
        XCTAssertTrue(passwordField.waitForExistence(timeout: 10))
        XCTAssertEqual(passwordField.value(forKey: "hasKeyboardFocus") as? Bool, true, "no focus on the way back")
        tap("use-recovery-key")
        XCTAssertEqual(keyField.value as? String, "ABCD", "going back dropped the typed key")

        let erase = XCUIKeyboardKey.delete.rawValue
        write(String(repeating: erase, count: 4), into: keyField, named: "Recovery Key")
        XCTAssertEqual(symbols(keyField.value as? String ?? ""), "", "a tap below the key put the caret before it")
        keyField.typeText(altered(key, at: 52).lowercased())
        tap("unlock-key")
        assertReadable("mistyped character", above: "unlock-key")

        for _ in 0..<3 { keyField.typeKey(.leftArrow, modifierFlags: []) }
        keyField.typeText(erase)
        keyField.typeText(String(Array(symbols(key))[52]))
        XCTAssertEqual(symbols(keyField.value as? String ?? ""), symbols(key), "the caret moved while correcting")
        tap("unlock-key")

        type("another long password", intoSecure: "New master password")
        type("another long password", intoSecure: "Repeat new master password")
        tap("set-password")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60), "the vault did not open")

        app.buttons["lock"].firstMatch.tap()
        type(password, intoSecure: "Master password")
        tap("unlock")
        assertReadable("use your Recovery Key", above: "unlock")
        app.terminate()
        launch()
        type("another long password", intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60), "the new password was refused")
    }

    func testBackgroundingClearsATypedRecoveryKey() throws {
        #if !os(iOS)
        throw XCTSkip("scene backgrounding is driven by the iOS Simulator only")
        #else
        createVault(biometrics: false)
        app.buttons["lock"].firstMatch.tap()
        tap("use-recovery-key")
        write("abcdefgh", into: keyField, named: "Recovery Key")
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20), "the key screen outlived the foreground")
        tap("use-recovery-key")
        XCTAssertEqual(symbols(keyField.value as? String ?? "ABCD"), "", "the typed key outlived the foreground")
        #endif
    }

    func testANewPasswordOnABiometricVaultAsksForFaceID() throws {
        #if !os(iOS)
        throw XCTSkip("the biometric flow is driven by the iOS Simulator only")
        #else
        let key = createVault(biometrics: true)
        app.buttons["lock"].firstMatch.tap()
        guard app.buttons["unlock-biometry"].waitForExistence(timeout: 10) else {
            throw XCTSkip("this simulator did not enrol a biometric unlock key")
        }
        Tour(app: app, scheme: "light").shot("25-unlock-biometry")
        tap("use-recovery-key")
        write(symbols(key), into: keyField, named: "Recovery Key")
        keyField.typeText("\n")
        type("another long password", intoSecure: "New master password")
        type("another long password", intoSecure: "Repeat new master password")
        tap("set-password")
        XCTAssertFalse(app.buttons["new-login"].waitForExistence(timeout: 3), "the password was saved unasked")
        refuseFace()
        XCTAssertTrue(
            app.staticTexts["Your master password was not changed. Confirm with Face ID to save it."]
                .waitForExistence(timeout: 20),
            "the refused save was not explained: \(diagnosis())"
        )
        Tour(app: app, scheme: "light").shot("27-save-failed")
        tap("set-password")
        for _ in 0..<10 where !app.buttons["new-login"].exists {
            matchFace()
            _ = app.buttons["new-login"].waitForExistence(timeout: 2)
        }
        XCTAssertTrue(app.buttons["new-login"].exists, "the new password was not saved: \(diagnosis())")
        #endif
    }

    func testANewPasswordAfterFaceIDWasResetTurnsItOff() throws {
        #if !os(iOS)
        throw XCTSkip("the biometric flow is driven by the iOS Simulator only")
        #else
        let key = createVault(biometrics: true)
        app.buttons["lock"].firstMatch.tap()
        guard app.buttons["unlock-biometry"].waitForExistence(timeout: 10) else {
            throw XCTSkip("this simulator did not enrol a biometric unlock key")
        }
        addTeardownBlock { self.enrolFace(true) }
        enrolFace(false)
        tap("use-recovery-key")
        write(symbols(key), into: keyField, named: "Recovery Key")
        tap("unlock-key")
        type("another long password", intoSecure: "New master password")
        type("another long password", intoSecure: "Repeat new master password")
        tap("set-password")
        XCTAssertTrue(
            app.staticTexts[
                "Master password changed. Face ID unlock was turned off because Face ID or the passcode on this device changed."
            ].waitForExistence(timeout: 60),
            "nothing said why Face ID is off: \(diagnosis())"
        )
        Tour(app: app, scheme: "light").shot("26-biometry-off")
        let search = searchField.frame
        let toast = app.descendants(matching: .any)["toast"].firstMatch.frame
        XCTAssertLessThanOrEqual(toast.maxY, search.minY, "the toast covers the search field")
        XCTAssertLessThan(search.minY - toast.maxY, 48, "the toast is not just above the search field")
        let dismiss = app.buttons["dismiss-toast"].firstMatch
        XCTAssertFalse(dismiss.waitForNonExistence(timeout: 6), "the reason left on its own")
        dismiss.tap()
        XCTAssertTrue(dismiss.waitForNonExistence(timeout: 10))

        enrolFace(true)
        app.terminate()
        launch()
        type("another long password", intoSecure: "Master password")
        XCTAssertFalse(app.buttons["unlock-biometry"].exists, "Face ID unlock is still offered")
        tap("unlock")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60), "the new password was refused")
        #endif
    }

    func testAToastStaysAboveTheEditor() {
        createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        if !app.buttons["copy-password"].exists {
            app.buttons["item-Example Mail"].firstMatch.tap()
        }
        XCTAssertTrue(app.buttons["copy-password"].waitForExistence(timeout: 20))
        let notice = app.staticTexts[
            "Password copied. iOS clears it after 30 seconds and keeps it off your other devices."
        ].firstMatch
        for _ in 0..<3 {
            tap("copy-password")
            app.buttons["edit-login"].firstMatch.tap()
            if notice.exists, notice.isHittable, app.buttons["save-login"].exists { return }
            tap("cancel-login")
        }
        XCTFail("the toast sat behind the editor: \(app.debugDescription)")
    }

    func testAnUnconfirmedRecoveryKeyComesBackAfterARelaunch() {
        launch(["-obsidian-reset"])
        tap("create-vault")
        type(password, intoSecure: "Master password")
        type(password, intoSecure: "Repeat master password")
        tap("create")
        XCTAssertTrue(
            app.descendants(matching: .any)["recovery-key"].firstMatch.waitForExistence(timeout: 60),
            "no recovery key"
        )

        app.terminate()
        launch()
        type(password, intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(
            app.descendants(matching: .any)["recovery-key"].firstMatch.waitForExistence(timeout: 60),
            "the unconfirmed recovery key did not come back: \(diagnosis())"
        )
        XCTAssertFalse(app.buttons["new-login"].exists)

        confirmRecoveryKey()
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 20))
    }

    func testCancellingAnEditedDraftAsksFirst() {
        createVault(biometrics: false)
        tap("new-login")
        type("Calder Works", into: "Title")
        tap("cancel-login")
        let keep = app.buttons["Keep editing"].firstMatch
        XCTAssertTrue(
            keep.waitForExistence(timeout: 10),
            "an edited draft closed without asking: \(app.debugDescription)"
        )
        keep.tap()
        XCTAssertTrue(app.textFields["Title"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertEqual(app.textFields["Title"].firstMatch.value as? String, "Calder Works")
        tap("cancel-login")
        app.buttons["Discard changes"].firstMatch.tap()
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 10))
    }

    #if os(iOS)
    private func replaceName(_ old: String, with new: String) {
        let delete = String(repeating: XCUIKeyboardKey.delete.rawValue, count: old.count)
        type(delete + new, into: "Name")
    }

    private func saveName() {
        tap("save-name")
        XCTAssertTrue(app.buttons["save-name"].waitForNonExistence(timeout: 20), "the name was not saved")
    }

    func testANameCanBeTypedInLandscape() {
        createVault(biometrics: false)
        choose("Personal")
        choose("Rename vault")
        XCUIDevice.shared.orientation = .landscapeLeft
        defer { XCUIDevice.shared.orientation = .portrait }
        replaceName("Personal", with: "")
        let keyboard = app.keyboards.element
        XCTAssertTrue(keyboard.waitForExistence(timeout: 10), "the software keyboard did not open")
        for part in [app.textFields["Name"].firstMatch, text(containing: "Give the vault a name.")] {
            XCTAssertTrue(part.waitForExistence(timeout: 10))
            XCTAssertTrue(app.frame.contains(part.frame), "\(part) is outside the screen")
            XCTAssertFalse(part.frame.intersects(keyboard.frame), "\(part) sits under the keyboard")
        }
        Tour(app: app, scheme: "native").screen("rename-landscape-keyboard")
    }

    func testARenamedVaultAndAccountStayAfterALock() {
        createVault(biometrics: false)
        choose("Personal")
        choose("Rename vault")
        replaceName("Personal", with: "")
        XCTAssertTrue(text(containing: "Give the vault a name.").waitForExistence(timeout: 10))
        let save = app.buttons["save-name"].firstMatch
        XCTAssertFalse(save.isEnabled, "a vault without a name can be saved")
        type("Lab", into: "Name")
        tap("vault-icon-plane")
        XCTAssertTrue(app.buttons["vault-icon-plane"].firstMatch.isSelected, "the icon was not chosen")
        let keyboard = app.keyboards.element
        if keyboard.exists {
            XCTAssertFalse(save.frame.intersects(keyboard.frame), "Save sits under the software keyboard")
        }
        saveName()

        openSettings()
        tap("change-name")
        type("Mara Demo", into: "Name")
        saveName()
        XCTAssertTrue(text(containing: "Mara Demo").waitForExistence(timeout: 10), "Settings has no name")
        tap("lock-vault")
        type(password, intoSecure: "Master password")
        tap("unlock")

        choose("Lab")
        openSettings()
        XCTAssertTrue(text(containing: "Mara Demo").waitForExistence(timeout: 10), "the name was lost")
        tap("change-name")
        replaceName("Mara Demo", with: "")
        XCTAssertTrue(text(containing: "Saving removes your name.").waitForExistence(timeout: 10))
        saveName()
        XCTAssertFalse(text(containing: "Mara Demo").exists, "the name was not removed")
    }
    #endif

    func testBackgroundingLocksTheVault() throws {
        #if !os(iOS)
        throw XCTSkip("scene backgrounding is driven by the iOS Simulator only")
        #else
        createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        backToList()
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20), "the vault stayed open in the background")
        XCTAssertFalse(app.buttons["item-Example Mail"].exists)
        #endif
    }

    func testTheClipboardExpiresWithTheAppInTheBackground() throws {
        #if !os(iOS)
        throw XCTSkip("the pasteboard expiry is an iOS feature")
        #else
        UIPasteboard.general.items = []
        createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        if !app.buttons["copy-password"].exists {
            app.buttons["item-Example Mail"].firstMatch.tap()
        }
        XCTAssertTrue(app.buttons["copy-password"].waitForExistence(timeout: 20))
        app.buttons["copy-password"].tap()
        XCTAssertTrue(UIPasteboard.general.hasStrings, "the copy did not reach the pasteboard")

        XCUIDevice.shared.press(.home)
        let expired = expectation(description: "the pasteboard entry expires")
        DispatchQueue.main.asyncAfter(deadline: .now() + clipboardSeconds + 5) { expired.fulfill() }
        wait(for: [expired], timeout: clipboardSeconds + 20)
        XCTAssertFalse(UIPasteboard.general.hasStrings, "the pasteboard entry outlived its expiry")
        #endif
    }

    func testABackupInFilesOpensWithItsOriginalKeyAndAddsOnce() throws {
        #if !os(iOS)
        throw XCTSkip("the Files picker is driven by the iOS Simulator only")
        #else
        let key = createVault(biometrics: false)
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        backToList()
        openSettings()
        XCTAssertTrue(app.switches["biometric-unlock"].firstMatch.exists, "the switch lost its role")
        tap("encrypted-backup")
        tap("save-backup")
        cancelFiles()
        XCTAssertTrue(app.buttons["save-backup"].waitForExistence(timeout: 10), "cancelling left the backup screen")
        XCTAssertFalse(app.staticTexts["backup-name"].exists, "a cancelled save was reported as saved")
        XCTAssertFalse(app.staticTexts["backup-error"].exists, "a cancelled save was reported as a failure")
        let name = saveBackupToFiles()
        XCTAssertTrue(name.hasPrefix("obsidian-backup-") && name.hasSuffix(".obsidian"), "wrong file name: \(name)")
        tap("backup-done")

        let otherKey = createVault(biometrics: false)
        openSettings()
        tap("open-encrypted-backup")
        tap("choose-backup-file")
        cancelFiles()
        XCTAssertTrue(app.buttons["choose-backup-file"].waitForExistence(timeout: 10), "cancelling left the restore screen")
        XCTAssertFalse(app.staticTexts["restore-error"].exists, "a cancelled choice was reported as a failure")

        chooseBackupInFiles(name)
        write(symbols(otherKey), into: keyField, named: "Recovery Key")
        tap("open-backup")
        assertReadable("does not open the backup", above: "open-backup")
        XCTAssertFalse(app.buttons["add-backup"].exists, "another vault's key reached the review")
        eraseKey()
        keyField.typeText(symbols(key))
        tap("open-backup")
        assertOneItemToAdd()
        XCTAssertFalse(keyField.exists, "the key stayed on screen after the backup opened")
        for detail in ["Example Mail", "mara@example.com", "a long mail password", "mail.example.com"] {
            XCTAssertFalse(text(containing: detail).exists, "the review shows more than counts")
        }
        tap("cancel-restore")

        openBackupInFiles(name, key: key)
        assertOneItemToAdd()
        tap("add-backup")
        XCTAssertTrue(app.staticTexts["1 item added"].waitForExistence(timeout: 60), "Add did not finish")
        XCTAssertTrue(app.staticTexts["Shares, organizations and emergency access of the old account did not come back."].exists)
        tap("restore-done")

        openBackupInFiles(name, key: key)
        XCTAssertTrue(
            app.staticTexts["Nothing new in this backup"].waitForExistence(timeout: 60),
            "the added item was not recognised"
        )
        XCTAssertTrue(app.staticTexts["1 item is already here."].exists)
        XCTAssertFalse(app.buttons["add-backup"].exists, "a backup with nothing new still offers Add")
        tap("restore-done")

        backToList()
        let items = app.buttons.matching(identifier: "item-Example Mail")
        XCTAssertTrue(items.firstMatch.waitForExistence(timeout: 20), "the added item is not in the list")
        XCTAssertEqual(items.count, 1, "the item was added twice")
        #endif
    }

    #if os(iOS)
    private var files: XCUIElement {
        app.navigationBars["FullDocumentManagerViewControllerNavigationBar"].firstMatch
    }

    private func poll(_ timeout: TimeInterval, until done: () -> Bool) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline, !done() {
            usleep(200_000)
        }
    }

    private func text(containing part: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", part)).firstMatch
    }

    private func cancelFiles() {
        XCTAssertTrue(files.waitForExistence(timeout: 30), "Files did not open")
        let close = app.navigationBars.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Close"])).firstMatch
        if close.waitForExistence(timeout: 5), close.isHittable {
            close.tap()
        } else {
            files.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.1)).press(
                forDuration: 0.1,
                thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.95))
            )
        }
        XCTAssertTrue(files.waitForNonExistence(timeout: 20), "Files stayed open after cancelling")
    }

    private func openDeviceStorage() {
        XCTAssertTrue(files.waitForExistence(timeout: 30), "Files did not open")
        let root = app.otherElements.matching(NSPredicate(
            format: "identifier BEGINSWITH %@",
            "DOC.browsingRoot Source: com.apple.FileProvider.LocalStorage, Title: On My "
        )).firstMatch
        let steps = [
            app.cells.matching(NSPredicate(
                format: "identifier BEGINSWITH 'DOC.sidebar.item.On My ' OR label BEGINSWITH 'On My '"
            )).firstMatch,
            app.tabBars.buttons["Browse"].firstMatch,
            app.buttons["DOC.navBarButton.backInHistory"].firstMatch,
            files.buttons["BackButton"].firstMatch,
        ]
        for _ in 0..<8 where !root.waitForExistence(timeout: 3) {
            steps.first { $0.exists && $0.isEnabled && $0.isHittable && !$0.isSelected }?.tap()
        }
        XCTAssertTrue(root.waitForExistence(timeout: 10), "Files did not open the storage on this device")
    }

    private func saveBackupToFiles() -> String {
        tap("save-backup")
        openDeviceStorage()
        tap("Save")
        let saved = app.staticTexts["backup-name"].firstMatch
        let keepBoth = app.buttons["Keep Both"].firstMatch
        poll(30) { saved.exists || keepBoth.exists }
        if !saved.exists, keepBoth.exists { keepBoth.tap() }
        XCTAssertTrue(saved.waitForExistence(timeout: 30), "the app did not report the saved backup")
        return saved.label
    }

    private func chooseBackupInFiles(_ name: String) {
        tap("choose-backup-file")
        openDeviceStorage()
        let stem = (name as NSString).deletingPathExtension
        let file = app.cells.matching(NSPredicate(
            format: "label IN %@ OR label BEGINSWITH %@ OR label BEGINSWITH %@ OR identifier BEGINSWITH %@",
            [name, stem], "\(name),", "\(stem),", "\(stem),"
        )).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 30), "Files does not list the saved backup")
        file.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.3)).tap()
        let chosen = app.staticTexts["backup-name"].firstMatch
        let open = app.navigationBars.buttons["Open"].firstMatch
        poll(20) { chosen.exists || (open.exists && open.isEnabled) }
        if !chosen.exists, open.exists { open.tap() }
        XCTAssertTrue(chosen.waitForExistence(timeout: 30), "the app did not read the chosen backup")
        XCTAssertEqual(chosen.label, name)
    }

    private func openBackupInFiles(_ name: String, key: String) {
        tap("open-encrypted-backup")
        chooseBackupInFiles(name)
        write(symbols(key), into: keyField, named: "Recovery Key")
        tap("open-backup")
    }

    private func assertOneItemToAdd() {
        let add = app.buttons["add-backup"].firstMatch
        XCTAssertTrue(add.waitForExistence(timeout: 60), "the backup did not open with its own key")
        XCTAssertEqual(add.label, "Add 1 item")
        XCTAssertTrue(app.staticTexts["Review the backup"].exists)
        XCTAssertTrue(text(containing: "1 to add · 0 already here").exists, "the vault changed before Add")
    }
    #endif

    private var largeText: Bool {
        #if os(iOS)
        UIApplication.shared.preferredContentSizeCategory.isAccessibilityCategory
        #else
        false
        #endif
    }

    private func keyboardShot(_ tour: Tour, _ name: String, into label: String, keeping button: String) {
        let field = app.secureTextFields[label].firstMatch.exists
            ? app.secureTextFields[label].firstMatch
            : app.textFields[label].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10), "no field \(label)")
        if !field.isHittable { app.swipeUp() }
        field.tap()
        let keyboard = app.keyboards.element
        let keyboardVisible = keyboard.waitForExistence(timeout: 5)
        tour.screen(name)
        if keyboardVisible, !largeText {
            let action = app.buttons[button].firstMatch
            XCTAssertTrue(action.exists, "no button \(button)")
            let frame = action.frame
            XCTAssertFalse(frame.isEmpty, "\(button) has no visible frame")
            XCTAssertTrue(app.frame.contains(frame), "\(button) is outside the app")
            XCTAssertFalse(frame.intersects(keyboard.frame), "\(button) sits under the software keyboard")
        }
    }

    @discardableResult
    private func assertCreateAboveKeyboard(enabled: Bool) -> XCUIElement? {
        #if os(iOS)
        guard UIDevice.current.userInterfaceIdiom == .phone else { return nil }
        let keyboard = app.keyboards.element
        let create = app.buttons["create"].firstMatch
        XCTAssertTrue(keyboard.exists, "the software keyboard closed on Create")
        let keyboardFrame = keyboard.frame
        XCTAssertFalse(keyboardFrame.isEmpty, "the software keyboard has no visible frame")
        let field = app.secureTextFields["Master password"].firstMatch
        XCTAssertEqual(field.value(forKey: "hasKeyboardFocus") as? Bool, true, "lost master password focus")
        guard !largeText else { return nil }
        XCTAssertTrue(create.exists, "no Create button")
        XCTAssertEqual(create.isEnabled, enabled)
        let frame = create.frame
        XCTAssertFalse(frame.isEmpty, "Create has no visible frame")
        XCTAssertTrue(app.frame.contains(frame), "Create is outside the app")
        XCTAssertLessThan(frame.maxY, keyboardFrame.minY, "Create needs space above the keyboard")
        return create
        #else
        return nil
        #endif
    }

    private func addTourLogins() {
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com"
        )
        addLogin(
            title: "Calder Works",
            username: "mara",
            secret: "another long password",
            website: "https://calder.example.org"
        )
    }

    func testScreenshotTour() {
        let environment = ProcessInfo.processInfo.environment
        let tour = Tour(app: app, scheme: environment["OBSIDIAN_APPEARANCE"] ?? "light")
        switch environment["OBSIDIAN_TOUR_PART"] {
        case "first":
            tourToMistypedKey(tour)
        case "second":
            let foreignKey = createVault(biometrics: false)
            app.terminate()
            let savedKey = createVault(biometrics: false)
            addTourLogins()
            app.terminate()
            launch()
            tap("use-recovery-key")
            tourFromForeignKey(tour, savedKey: savedKey, foreignKey: foreignKey)
        default:
            let foreignKey = createVault(biometrics: false)
            app.terminate()
            let savedKey = tourToMistypedKey(tour)
            tourFromForeignKey(tour, savedKey: savedKey, foreignKey: foreignKey)
        }
    }

    #if os(iOS)
    func testDesignTour() {
        let tour = Tour(app: app, scheme: "design")
        let tablet = UIDevice.current.userInterfaceIdiom == .pad
        createVault(biometrics: false)
        addLogin(title: "Example Bank", username: "4471-demo", website: "https://bank.example.com")
        addLogin(
            title: "Shop Example",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://shop.example.com"
        )
        addLogin(
            title: "Example Mail",
            username: "mara@example.com",
            secret: "a long mail password",
            website: "https://mail.example.com/login"
        )
        if tablet { XCUIDevice.shared.orientation = .landscapeLeft }
        for scheme in ["light", "dark"] {
            openSettings()
            tap("appearance")
            tap("appearance-\(scheme)")
            XCTAssertTrue(app.buttons["appearance-\(scheme)"].firstMatch.isSelected, "\(scheme) was not selected")
            tour.shot("30-appearance-\(scheme)")
            tap("back")
            XCTAssertTrue(app.buttons["lock-vault"].firstMatch.waitForExistence(timeout: 10), "Settings did not come back")
            tour.shot("31-settings-\(scheme)")
            tap("back")
            XCTAssertTrue(app.buttons["lock"].firstMatch.waitForExistence(timeout: 10), "the list did not come back")
            tour.shot("32-vault-\(scheme)")
            menuShot(tour, "33-sort-\(scheme)", opening: "sort-items")
            menuShot(tour, "34-filter-\(scheme)", opening: "filter-items")
            menuShot(tour, "52-vault-menu-all-\(scheme)", opening: "vault-menu")
            choose("Personal")
            menuShot(tour, "53-vault-menu-\(scheme)", opening: "vault-menu")
            choose("Rename vault")
            XCTAssertTrue(app.buttons["save-name"].firstMatch.waitForExistence(timeout: 10), "no rename sheet")
            tour.shot("54-rename-vault-\(scheme)")
            app.textFields["Name"].firstMatch.tap()
            tour.shot("55-rename-vault-keyboard-\(scheme)")
            tap("close-name")
            choose("All items")

            tap("item-Example Mail")
            XCTAssertTrue(app.buttons["copy-password"].firstMatch.waitForExistence(timeout: 20), "the item did not open")
            tour.shot("35-item-\(scheme)")
            tap("copy-password")
            tour.screen("36-copied-\(scheme)")
            tap("edit-login")
            XCTAssertTrue(app.textFields["Title"].firstMatch.waitForExistence(timeout: 10), "the editor did not open")
            tour.shot("37-editor-\(scheme)")
            tap("generate-password")
            XCTAssertTrue(
                app.buttons["use-generated-password"].firstMatch.waitForExistence(timeout: 10), "no generator"
            )
            tour.shot("38-generator-\(scheme)")
            tap("use-generated-password")
            tap("Show password")
            let filled = app.textFields["Password"].firstMatch
            XCTAssertTrue(filled.waitForExistence(timeout: 10), "the password was not shown")
            let made = filled.value as? String ?? ""
            XCTAssertEqual(made.count, 20, "the generated password did not reach the draft")
            if tablet {
                tap("copy-row-Example Mail")
                XCTAssertTrue(app.descendants(matching: .any)["toast"].firstMatch.waitForExistence(timeout: 10))
                XCTAssertEqual(filled.value as? String, made, "copying from the list changed the draft")
            }
            tap("cancel-login")
            let discard = app.buttons["Discard changes"].firstMatch
            XCTAssertTrue(discard.waitForExistence(timeout: 10), "a changed draft closed without asking")
            discard.tap()
            XCTAssertTrue(app.buttons["edit-login"].firstMatch.waitForExistence(timeout: 10), "the item did not come back")
            backToList()
            tap("lock")
            XCTAssertTrue(app.buttons["unlock"].firstMatch.waitForExistence(timeout: 20), "the vault did not lock")
            tour.shot("39-unlock-\(scheme)")
            if scheme == "light" {
                type(password, intoSecure: "Master password")
                tap("unlock")
                XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60), "the vault did not open again")
            }
        }
    }

    private func menuShot(_ tour: Tour, _ name: String, opening identifier: String) {
        tap(identifier)
        tour.screen(name)
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.8)).tap()
        Thread.sleep(forTimeInterval: 0.8)
    }
    #endif

    @discardableResult
    private func tourToMistypedKey(_ tour: Tour) -> String {
        launch(["-obsidian-reset"])
        tour.shot("01-welcome")
        tap("create-vault")
        type("short", intoSecure: "Master password")
        tour.shot("02-create-weak")
        assertCreateAboveKeyboard(enabled: false)
        type(" and a longer passphrase", intoSecure: "Master password")
        type("short and a longer passphrase", intoSecure: "Repeat master password")
        tour.shot("03-create")
        keyboardShot(tour, "03b-create-keyboard", into: "Master password", keeping: "create")
        if let create = assertCreateAboveKeyboard(enabled: true) {
            let keyboardFrame = app.keyboards.element.frame
            let details = "Create \(create.frame), keyboard \(keyboardFrame), isHittable=\(create.isHittable)"
            XCTContext.runActivity(named: details) { _ in
                create.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
            }
        } else {
            tap("create")
        }
        let key = app.descendants(matching: .any)["recovery-key"].firstMatch
        XCTAssertTrue(key.waitForExistence(timeout: 60))
        tour.shot("04-recovery-key")
        let savedKey = key.label
        tap("key-saved")
        keyboardShot(
            tour,
            "04b-recovery-keyboard",
            into: "Last four characters of the Recovery Key",
            keeping: "confirm-key"
        )
        let tail = app.textFields["Last four characters of the Recovery Key"].firstMatch
        let resting = tail.frame.minX
        type("wrong", into: "Last four characters of the Recovery Key")
        tap("confirm-key")
        assertReadable("does not match", error: "key-tail-error", above: "confirm-key")
        tour.screen("04c-recovery-wrong")
        tail.tap()
        XCTAssertEqual(tail.frame.minX, resting, accuracy: 1, "the field moved when the error appeared")
        tail.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 8))
        tail.typeText(String(symbols(savedKey).suffix(4)))
        tap("confirm-key")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 20))
        tour.shot("05-empty-vault")

        addTourLogins()
        if app.buttons["item-Example Mail"].exists {
            app.buttons["item-Example Mail"].firstMatch.tap()
        }
        XCTAssertTrue(app.staticTexts["Example Mail"].firstMatch.exists)
        XCTAssertFalse(app.navigationBars.staticTexts["Example Mail"].exists, "the title shows twice")
        assertButtonsLeaveRoomForTheValue()
        tour.shot("06-item-detail")
        if app.buttons["copy-password"].exists {
            app.buttons["copy-password"].tap()
            tour.screen("07-copied")
        }
        backToList()
        tap("new-login")
        tour.shot("08-new-login")
        tap("cancel-login")
        let search = searchField
        if search.waitForExistence(timeout: 10) {
            search.tap()
            search.typeText("calder")
            tour.shot("09-search")
            if app.buttons["Cancel"].firstMatch.exists { app.buttons["Cancel"].firstMatch.tap() }
        }
        app.terminate()
        launch()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20))
        tour.shot("10-locked")
        keyboardShot(tour, "11-unlock-keyboard", into: "Master password", keeping: "unlock")
        type("not the master password", intoSecure: "Master password")
        tap("unlock")
        assertReadable("use your Recovery Key", above: "unlock")
        tour.shot("12-unlock-error")

        tap("use-recovery-key")
        tour.shot("15-key-empty")
        write(String(symbols(savedKey).prefix(22)), into: keyField, named: "Recovery Key")
        tour.screen("16-key-partial")
        keyField.typeText(String(symbols(savedKey).dropFirst(22)))
        tour.screen("17-key-complete")
        keyField.typeText(XCUIKeyboardKey.delete.rawValue)
        keyField.typeText(String(altered(savedKey, at: 55).suffix(1)))
        tap("unlock-key")
        assertReadable("mistyped character", above: "unlock-key")
        tour.screen("18-key-mistyped")
        return savedKey
    }

    private func tourFromForeignKey(_ tour: Tour, savedKey: String, foreignKey: String) {
        eraseKey()
        keyField.typeText(symbols(foreignKey))
        tap("unlock-key")
        assertReadable("does not open this vault", above: "unlock-key")
        tour.screen("19-key-foreign")
        eraseKey()
        keyField.typeText(symbols(savedKey))
        tap("unlock-key")
        XCTAssertTrue(app.buttons["set-password"].waitForExistence(timeout: 30), "the Recovery Key was refused")
        tour.shot("20-new-password")
        type("another pass", intoSecure: "New master password")
        tour.shot("21-new-password-weak")
        app.secureTextFields["New master password"].firstMatch.typeText(" of unrelated words")
        type("another pass", intoSecure: "Repeat new master password")
        assertReadable("are different", error: "password-mismatch", above: "set-password")
        tour.screen("21b-new-password-differs")
        app.secureTextFields["Repeat new master password"].firstMatch.typeText(" of unrelated words")
        tour.screen("22-new-password-ready")
        tap("set-password")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60))
        tour.shot("23-password-changed")
        openSettings()
        tour.shot("24-settings")
        #if os(iOS)
        backToList()
        #endif

        app.terminate()
        launch()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20))
        type("another pass of unrelated words", intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 60))
        if app.buttons["item-Example Mail"].firstMatch.exists {
            app.buttons["item-Example Mail"].firstMatch.tap()
        }
        if app.buttons["edit-login"].firstMatch.waitForExistence(timeout: 10) {
            app.buttons["edit-login"].firstMatch.tap()
            XCTAssertTrue(app.textFields["Title"].firstMatch.waitForExistence(timeout: 10))
            tour.shot("13-edit-login")
            #if os(iOS)
            XCUIDevice.shared.press(.home)
            tour.screen("14-editor-cover")
            #endif
        }
    }
}

private struct Tour {
    let app: XCUIApplication
    let scheme: String

    func shot(_ name: String) {
        #if os(iOS)
        screen(name)
        #else
        Thread.sleep(forTimeInterval: 0.8)
        keep(name, app.screenshot())
        #endif
    }

    func screen(_ name: String) {
        Thread.sleep(forTimeInterval: 0.8)
        keep(name, XCUIScreen.main.screenshot())
    }

    private func keep(_ name: String, _ screenshot: XCUIScreenshot) {
        if let folder = ProcessInfo.processInfo.environment["OBSIDIAN_SHOTS"] {
            let file = URL(fileURLWithPath: folder).appendingPathComponent("\(name).png")
            XCTAssertNoThrow(try screenshot.pngRepresentation.write(to: file))
        }
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = "\(name)-\(scheme)"
        attachment.lifetime = .keepAlways
        XCTContext.runActivity(named: attachment.name ?? name) { $0.add(attachment) }
    }
}
