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

    private func post(_ name: String) {
        typealias Post = @convention(c) (UnsafePointer<CChar>) -> UInt32
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "notify_post") else { return }
        _ = unsafeBitCast(symbol, to: Post.self)(name)
    }

    private func diagnosis() -> String {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let error = app.staticTexts["unlock-error"].firstMatch
        return [
            error.exists ? error.label : "no error shown",
            app.buttons["new-login"].firstMatch.exists ? "vault list open" : "no vault list",
            app.buttons["unlock"].firstMatch.exists ? "unlock screen up" : "no unlock screen",
            springboard.alerts.firstMatch.exists ? springboard.alerts.firstMatch.label : "no system sheet",
        ].joined(separator: " / ")
    }

    private func matchFace() {
        post("com.apple.BiometricKit_Sim.pearl.match")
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
            if !field.isHittable { app.swipeUp() }
            field.tap()
            if field.value(forKey: "hasKeyboardFocus") as? Bool == true { break }
            XCTAssertNotEqual(attempt, 2, "\(label) never took keyboard focus")
        }
        field.typeText(text)
    }

    private func backToList() {
        if app.buttons["lock"].firstMatch.exists { return }
        let back = app.navigationBars.buttons.element(boundBy: 0)
        if back.exists, back.isHittable { back.tap() }
        XCTAssertTrue(app.buttons["lock"].firstMatch.waitForExistence(timeout: 10), "did not return to the vault list")
    }

    private func createVault(biometrics: Bool) {
        app.launchArguments = ["-obsidian-reset"]
        app.launch()
        tap("create-vault")
        type(password, intoSecure: "Master password")
        type(password, intoSecure: "Repeat master password")
        let toggle = app.switches["use-biometry"].firstMatch
        if toggle.exists, (toggle.value as? String == "1") != biometrics {
            toggle.tap()
        }
        tap("create")
        confirmRecoveryKey()
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 20), "vault list did not open")
    }

    @discardableResult
    private func confirmRecoveryKey() -> String {
        let key = app.descendants(matching: .any)["recovery-key"].firstMatch
        XCTAssertTrue(key.waitForExistence(timeout: 60), "no recovery key")
        let shown = key.label
        type("wrong", into: "Last four characters of the Recovery Key")
        tap("confirm-key")
        XCTAssertTrue(
            app.staticTexts["key-tail-error"].waitForExistence(timeout: 5),
            "a wrong last four was accepted"
        )
        let field = app.textFields["Last four characters of the Recovery Key"].firstMatch
        field.tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 8))
        type(String(shown.replacingOccurrences(of: "-", with: "").suffix(4)), into: "Last four characters of the Recovery Key")
        tap("confirm-key")
        return shown
    }

    private func addLogin(title: String, username: String, secret: String, website: String) {
        tap("new-login")
        type(title, into: "Title")
        type(username, into: "Username")
        type(secret, intoSecure: "Password")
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
        app.buttons["lock"].firstMatch.tap()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 10), "lock did not show the unlock screen")
        XCTAssertFalse(app.buttons["item-Example Mail"].exists)

        type(password, intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(app.buttons["item-Example Mail"].waitForExistence(timeout: 60), "password unlock failed")
    }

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

        let search = app.searchFields.firstMatch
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
                app.launchArguments = []
                app.launch()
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
        app.buttons["copy-password"].tap()
        app.buttons["edit-login"].firstMatch.tap()
        let dismiss = app.buttons["dismiss-toast"].firstMatch
        XCTAssertTrue(dismiss.waitForExistence(timeout: 10), "no toast over the editor")
        XCTAssertTrue(app.buttons["save-login"].exists)
        dismiss.tap()
        XCTAssertTrue(dismiss.waitForNonExistence(timeout: 10), "the toast sat behind the editor")
    }

    func testAnUnconfirmedRecoveryKeyComesBackAfterARelaunch() {
        app.launchArguments = ["-obsidian-reset"]
        app.launch()
        tap("create-vault")
        type(password, intoSecure: "Master password")
        type(password, intoSecure: "Repeat master password")
        tap("create")
        XCTAssertTrue(
            app.descendants(matching: .any)["recovery-key"].firstMatch.waitForExistence(timeout: 60),
            "no recovery key"
        )

        app.terminate()
        app.launchArguments = []
        app.launch()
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

    private func keyboardShot(_ tour: Tour, _ name: String, into label: String, keeping button: String) {
        let field = app.secureTextFields[label].firstMatch.exists
            ? app.secureTextFields[label].firstMatch
            : app.textFields[label].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10), "no field \(label)")
        if !field.isHittable { app.swipeUp() }
        field.tap()
        let keyboard = app.keyboards.element.waitForExistence(timeout: 5)
        Thread.sleep(forTimeInterval: 0.8)
        tour.screen(name)
        if keyboard {
            XCTAssertTrue(
                app.buttons[button].firstMatch.isHittable,
                "\(button) sits under the software keyboard"
            )
        }
    }

    func testScreenshotTour() {
        let appearance = ProcessInfo.processInfo.environment["OBSIDIAN_APPEARANCE"] ?? "light"
        let tour = Tour(app: app, scheme: appearance)
        app.launchArguments = ["-obsidian-appearance", appearance, "-obsidian-reset"]
        app.launch()
        tour.shot("01-welcome")
        tap("create-vault")
        type("short", intoSecure: "Master password")
        tour.shot("02-create-weak")
        type(" and a longer passphrase", intoSecure: "Master password")
        type("short and a longer passphrase", intoSecure: "Repeat master password")
        tour.shot("03-create")
        keyboardShot(tour, "03b-create-keyboard", into: "Master password", keeping: "create")
        tap("create")
        let key = app.descendants(matching: .any)["recovery-key"].firstMatch
        XCTAssertTrue(key.waitForExistence(timeout: 60))
        tour.shot("04-recovery-key")
        keyboardShot(
            tour,
            "04b-recovery-keyboard",
            into: "Last four characters of the Recovery Key",
            keeping: "confirm-key"
        )
        type(
            String(key.label.replacingOccurrences(of: "-", with: "").suffix(4)),
            into: "Last four characters of the Recovery Key"
        )
        tap("confirm-key")
        XCTAssertTrue(app.buttons["new-login"].waitForExistence(timeout: 20))
        tour.shot("05-empty-vault")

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
        if app.buttons["item-Example Mail"].exists {
            app.buttons["item-Example Mail"].firstMatch.tap()
        }
        tour.shot("06-item-detail")
        if app.buttons["copy-password"].exists {
            app.buttons["copy-password"].tap()
            tour.shot("07-copied")
        }
        backToList()
        tap("new-login")
        tour.shot("08-new-login")
        app.buttons["Cancel"].firstMatch.tap()
        let search = app.searchFields.firstMatch
        if search.waitForExistence(timeout: 10) {
            search.tap()
            search.typeText("calder")
            tour.shot("09-search")
            if app.buttons["Cancel"].firstMatch.exists { app.buttons["Cancel"].firstMatch.tap() }
        }
        app.terminate()
        app.launchArguments = ["-obsidian-appearance", appearance]
        app.launch()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20))
        tour.shot("10-locked")
        keyboardShot(tour, "11-unlock-keyboard", into: "Master password", keeping: "unlock")
        type("not the master password", intoSecure: "Master password")
        tap("unlock")
        XCTAssertTrue(app.staticTexts["unlock-error"].waitForExistence(timeout: 30), "no unlock error")
        tour.shot("12-unlock-error")

        app.terminate()
        app.launch()
        XCTAssertTrue(app.buttons["unlock"].waitForExistence(timeout: 20))
        type("short and a longer passphrase", intoSecure: "Master password")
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
        Thread.sleep(forTimeInterval: 0.8)
        keep(name, XCTAttachment(screenshot: app.screenshot()))
    }

    func screen(_ name: String) {
        keep(name, XCTAttachment(screenshot: XCUIScreen.main.screenshot()))
    }

    private func keep(_ name: String, _ attachment: XCTAttachment) {
        attachment.name = "\(name)-\(scheme)"
        attachment.lifetime = .keepAlways
        XCTContext.runActivity(named: attachment.name ?? name) { $0.add(attachment) }
    }
}
