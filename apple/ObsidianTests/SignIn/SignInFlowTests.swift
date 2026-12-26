import Foundation
import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
private final class FakeBrowser {
    var answers: [Result<URL, Error>] = []
    var during: (() async -> Void)?
    private(set) var pages: [URL] = []

    func open(_ page: URL) async throws -> URL {
        pages.append(page)
        if let hook = during {
            during = nil
            await hook()
        }
        guard !answers.isEmpty else { return SignInFlowTests.returnUrl }
        return try answers.removeFirst().get()
    }
}

@MainActor
final class SignInFlowTests: XCTestCase {
    nonisolated static let returnUrl = URL(
        string: "https://portal.lunarlabs.dev/connect/obsidian/done?code=fake"
    )!
    private let password = "long master password"
    private let secretKey = "S1-11111-11111-11111-11111-11111-11111"
    private let account = "a734029c81df4b029e51f6a06b7c1e32"
    private let selfHosted = CheckedServer(
        serverUrl: "https://vault.example.com", builtIn: false, signupMode: .open
    )
    private var browser: FakeBrowser!

    override func setUp() async throws {
        browser = FakeBrowser()
    }

    private func model(_ vault: FakeVault) -> AppModel {
        let browser = browser!
        return AppModel(
            session: vault, watchDeviceLock: false, browser: { try await browser.open($0) }, biometry: nil
        )
    }

    private func existing() -> FakeVault {
        let vault = FakeVault()
        vault.entersAs = .success(.existing(accountId: account))
        return vault
    }

    private func type(into model: AppModel) {
        model.typed = SignInDraft(account: account, secretKey: secretKey, password: password)
    }

    private func onSelfHosted(_ vault: FakeVault, _ server: CheckedServer? = nil) async -> AppModel {
        let model = model(vault)
        vault.checked = .success(server ?? selfHosted)
        model.changeInstance()
        model.address = "https://vault.example.com"
        await model.checkInstance()
        model.useInstance(model.candidate)
        return model
    }

    private func signedUp(_ model: AppModel) async {
        await model.createVault(password: password, withBiometrics: false)
        await model.finishRecoveryKey()
    }

    func testANewAccountCreatesTheVaultAndSignsItUp() async {
        let vault = FakeVault()
        let model = model(vault)

        await model.continueWithMoonstead()
        XCTAssertEqual(browser.pages, [FakeVault.signInPage])
        XCTAssertEqual(vault.returned, [Self.returnUrl.absoluteString])
        XCTAssertEqual(model.phase, .creating)
        XCTAssertFalse(vault.created)

        await model.createVault(password: password, withBiometrics: false)
        XCTAssertEqual(model.phase, .recoveryKey(FakeVault.recoveryKey))
        XCTAssertEqual(model.accountKit?.secretKey, String(decoding: FakeVault.secretKey, as: UTF8.self))
        XCTAssertTrue(vault.signUps.isEmpty, "the account was registered before the kit was checked")

        await model.finishRecoveryKey()
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(vault.signUps, [
            FakeVault.SignInCall(
                server: builtInServerUrl(),
                secretKey: String(decoding: FakeVault.secretKey, as: UTF8.self),
                password: password
            ),
        ])
        XCTAssertEqual(model.linkedServerName, "Moonstead")
        XCTAssertNil(model.signUpPassword)
        XCTAssertFalse(model.signUpPending)
    }

    func testAnExistingAccountOpensItsVault() async {
        let vault = existing()
        let model = model(vault)

        await model.continueWithMoonstead()
        XCTAssertEqual(model.phase, .signIn)
        XCTAssertFalse(model.canOpenVault)
        await model.openVault()
        XCTAssertTrue(vault.signIns.isEmpty)

        type(into: model)
        await model.openVault()
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(vault.signIns.map(\.server), [builtInServerUrl()])
        XCTAssertEqual(vault.signIns.map(\.secretKey), [secretKey])
        XCTAssertEqual(model.typed, SignInDraft())
    }

    func testAWrongReturnOrASilentServiceShowsTryAgainAndCanBeRepeated() async {
        let refusals: [ObsidianError] = [
            .SignInReturnInvalid, .SignInRefused, .SignInUnavailable, .SyncTransport, .SyncHttp(status: 500),
        ]
        for refusal in refusals {
            let vault = existing()
            vault.entersAs = .failure(refusal)
            let model = model(vault)

            await model.continueWithMoonstead()
            XCTAssertEqual(model.phase, .browser, "\(refusal)")
            XCTAssertTrue(model.browserFailed, "\(refusal)")

            vault.entersAs = .success(.existing(accountId: account))
            await model.askMoonstead()
            XCTAssertEqual(model.phase, .signIn, "\(refusal)")
            XCTAssertFalse(model.browserFailed)
            XCTAssertEqual(vault.signInsStarted, 2)
        }
    }

    func testABrowserThatCannotOpenShowsTryAgain() async {
        browser.answers = [.failure(ObsidianError.SignInUnavailable)]
        let vault = FakeVault()
        let model = model(vault)

        await model.continueWithMoonstead()

        XCTAssertEqual(model.phase, .browser)
        XCTAssertTrue(model.browserFailed)
        XCTAssertTrue(vault.returned.isEmpty)
    }

    func testClosingTheBrowserOrRefusingThereGoesBackToWelcomeWithoutAMessage() async {
        browser.answers = [.failure(ObsidianError.SignInCancelled)]
        let vault = FakeVault()
        let model = model(vault)
        await model.continueWithMoonstead()
        XCTAssertEqual(model.phase, .welcome)
        XCTAssertTrue(vault.returned.isEmpty)

        vault.entersAs = .failure(.SignInCancelled)
        await model.continueWithMoonstead()
        XCTAssertEqual(model.phase, .welcome)
        XCTAssertNil(model.failure)
        XCTAssertNil(model.toast)
    }

    func testAReturnAfterCancelIsIgnored() async {
        let vault = existing()
        let model = model(vault)
        browser.during = { await model.cancelBrowser() }

        await model.continueWithMoonstead()

        XCTAssertEqual(model.phase, .welcome)
        XCTAssertTrue(vault.returned.isEmpty, "a return without a running sign-in reached the core")
        XCTAssertGreaterThan(vault.signInsCancelled, 0)
    }

    func testAnExpiredTicketGoesThroughTheBrowserAgainAndRepeatsWithTheTypedText() async {
        let vault = existing()
        vault.signInAnswers = [.SignInExpired, nil]
        let model = model(vault)
        await model.continueWithMoonstead()
        type(into: model)
        var kept: SignInDraft?
        browser.during = { kept = model.typed }

        await model.openVault()

        XCTAssertEqual(kept, SignInDraft(account: account, secretKey: secretKey, password: password))
        XCTAssertEqual(browser.pages.count, 2)
        XCTAssertEqual(vault.signIns.count, 2)
        XCTAssertEqual(vault.signIns.first, vault.signIns.last)
        XCTAssertEqual(model.phase, .open)
    }

    func testAnExpiredTicketDuringSignUpRepeatsTheSignUp() async {
        let vault = FakeVault()
        vault.signUpAnswers = [.SignInExpired, nil]
        let model = model(vault)
        await model.continueWithMoonstead()

        await signedUp(model)

        XCTAssertEqual(browser.pages.count, 2)
        XCTAssertEqual(vault.signUps.count, 2)
        XCTAssertEqual(vault.signUps.first, vault.signUps.last)
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(model.signUpPending)
    }

    func testCancellingTheBrowserAfterTheVaultExistsOpensItAndNeverShowsWelcome() async {
        let vault = FakeVault()
        vault.signUpAnswers = [.SignInExpired]
        let model = model(vault)
        await model.continueWithMoonstead()
        browser.answers = [.failure(ObsidianError.SignInCancelled)]

        await signedUp(model)

        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(model.toast?.failure, true)
        XCTAssertTrue(model.signUpPending)
        XCTAssertNil(model.linkedServerName)
    }

    func testAFailedSignUpStaysOnTheCheckAndConfirmRepeatsIt() async {
        let vault = FakeVault()
        vault.signUpAnswers = [.SyncTransport, nil]
        let model = model(vault)
        await model.continueWithMoonstead()

        await signedUp(model)
        XCTAssertEqual(model.phase, .recoveryKey(FakeVault.recoveryKey))
        XCTAssertEqual(model.failure?.hasPrefix("Moonstead did not answer"), true)

        await model.finishRecoveryKey()
        XCTAssertNil(model.failure)
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(vault.signUps.count, 2)
    }

    func testAnUnfinishedSignUpContinuesAfterTheNextPasswordUnlock() async {
        let vault = FakeVault()
        vault.signUpAnswers = [.SyncTransport, nil]
        let model = model(vault)
        await model.continueWithMoonstead()
        await signedUp(model)

        model.lock()
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.signUpPassword)
        await model.unlock(password: password)

        XCTAssertEqual(vault.signUps.count, 2)
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(model.signUpPending)
    }

    func testWrongKeysNameTheFieldAndKeepWhatWasTyped() async {
        let vault = existing()
        vault.signInAnswers = [.WrongCredential, .SecretKeyMismatch, .SyncTransport]
        let model = model(vault)
        await model.continueWithMoonstead()
        type(into: model)
        let typed = model.typed

        await model.openVault()
        XCTAssertEqual(model.signInFault, .password(
            "Sign-in was refused. The master password or Secret Key is incorrect. Obsidian does not say which one."
        ))
        await model.openVault()
        XCTAssertEqual(model.signInFault, .secretKey(Messages.secretKeyMismatch))
        await model.openVault()
        XCTAssertEqual(model.signInFault, .server(Messages.moonsteadSilent))
        XCTAssertEqual(model.typed, typed)
        XCTAssertEqual(model.phase, .signIn)
        XCTAssertFalse(vault.created)
    }

    func testARelaunchStartsWithTheBuiltInServer() async {
        let vault = FakeVault()
        let first = await onSelfHosted(vault)
        XCTAssertEqual(first.server, selfHosted.serverUrl)

        let relaunched = model(vault)

        XCTAssertEqual(relaunched.phase, .welcome)
        XCTAssertEqual(relaunched.server, builtInServerUrl())
        XCTAssertTrue(relaunched.usesMoonstead)
    }

    func testTheWarningComesBeforeTheSwitchAndTheDefaultComesBack() async {
        let vault = FakeVault()
        vault.checked = .success(selfHosted)
        let model = model(vault)
        model.changeInstance()
        model.address = " https://vault.example.com "

        await model.checkInstance()
        XCTAssertEqual(model.candidate, selfHosted)
        XCTAssertTrue(model.usesMoonstead, "the server changed before the warning was accepted")

        model.useInstance(nil)
        XCTAssertEqual(model.phase, .welcome)
        XCTAssertTrue(model.usesMoonstead)

        model.changeInstance()
        model.address = "https://vault.example.com"
        await model.checkInstance()
        model.useInstance(model.candidate)
        XCTAssertEqual(model.phase, .welcome)
        XCTAssertEqual(model.server, selfHosted.serverUrl)

        model.changeInstance()
        XCTAssertEqual(model.address, selfHosted.serverUrl)
        model.useInstance(nil)
        XCTAssertTrue(model.usesMoonstead)
    }

    func testTheBuiltInAddressNeedsNoWarning() async {
        let vault = FakeVault()
        vault.checked = .success(CheckedServer(serverUrl: builtInServerUrl(), builtIn: true, signupMode: .open))
        let model = model(vault)
        model.changeInstance()
        model.address = builtInServerUrl()

        await model.checkInstance()

        XCTAssertEqual(model.phase, .welcome)
        XCTAssertNil(model.candidate)
        XCTAssertTrue(model.usesMoonstead)
    }

    func testEveryRefusedAddressSaysWhy() async {
        let answers: [(String, ObsidianError?, String)] = [
            (" ", nil, "Enter the server address."),
            ("http://vault.example.com", .InsecureAddress, Messages.addressInsecure),
            ("vault.example.com", .InvalidInput, Messages.addressMalformed),
            (
                "https://vault.example.com", .SyncTransport,
                "vault.example.com did not answer. Check the address and your connection."
            ),
            (
                "https://vault.example.com:8443", .NotObsidianServer,
                "vault.example.com:8443 answered, but it is not an Obsidian server."
            ),
            (
                "https://vault.example.com", .HostedServerRefused,
                "vault.example.com uses an account system that this app does not support."
            ),
        ]
        for (address, refusal, text) in answers {
            let vault = FakeVault()
            if let refusal { vault.checked = .failure(refusal) }
            let model = model(vault)
            model.changeInstance()
            model.address = address

            await model.checkInstance()

            XCTAssertEqual(model.fieldFailure, text)
            XCTAssertEqual(model.address, address)
            XCTAssertNil(model.candidate)
            XCTAssertTrue(model.usesMoonstead)
        }
    }

    func testASelfHostedAccountIsCreatedWithoutTheBrowser() async {
        let vault = FakeVault()
        let model = await onSelfHosted(vault)

        await model.continueWithMoonstead()
        XCTAssertEqual(model.phase, .welcome)
        model.createAccount()
        await signedUp(model)

        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(vault.signUps.map(\.server), [selfHosted.serverUrl])
        XCTAssertTrue(browser.pages.isEmpty)
        XCTAssertEqual(model.linkedServerName, "vault.example.com")
    }

    func testAServerWithoutOpenSignUpCreatesNoVault() async {
        let vault = FakeVault()
        let model = await onSelfHosted(
            vault, CheckedServer(serverUrl: selfHosted.serverUrl, builtIn: false, signupMode: .closed)
        )

        model.createAccount()

        XCTAssertEqual(model.phase, .welcome)
        XCTAssertEqual(model.toast?.text, Messages.closedSignUp(selfHosted.serverUrl))
        XCTAssertFalse(vault.created)
    }

    func testSelfHostedLogInSendsTheAccountAndNamesTheHostWhenItIsSilent() async {
        let vault = FakeVault()
        vault.signInAnswers = [.SyncTransport, nil]
        let model = await onSelfHosted(vault)
        model.logIn()
        type(into: model)
        model.typed.account = "a734"
        await model.openVault()
        XCTAssertEqual(model.signInFault, .account(Messages.accountIdLength))
        XCTAssertTrue(vault.signIns.isEmpty)

        model.typed.account = "A734 029C 81DF 4B02 9E51 F6A0 6B7C 1E32"
        await model.openVault()
        XCTAssertEqual(
            model.signInFault,
            .server("vault.example.com did not answer. Check the address and your connection.")
        )
        XCTAssertEqual(model.signInFault?.retries, true)

        await model.openVault()
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(vault.signIns.map(\.account), [account, account])
        XCTAssertEqual(vault.signIns.map(\.server), [selfHosted.serverUrl, selfHosted.serverUrl])
    }

    func testAKitFillsTheKeysAndNeverChangesTheServer() async {
        let vault = existing()
        let model = model(vault)
        await model.continueWithMoonstead()

        XCTAssertFalse(model.useKit(Data("not a kit".utf8)))
        XCTAssertNil(model.signInFault)

        vault.kit = .failure(.KitForAnotherAccount)
        XCTAssertTrue(model.useKit(Data()))
        XCTAssertEqual(model.signInFault, .kit(Messages.kitOfAnotherAccount))

        vault.kit = .success(kit(for: "https://other.example.com"))
        XCTAssertTrue(model.useKit(Data()))
        XCTAssertEqual(model.typed, SignInDraft())
        XCTAssertTrue(model.usesMoonstead)

        vault.kit = .success(kit(for: builtInServerUrl()))
        XCTAssertTrue(model.useKit(Data()))
        XCTAssertNil(model.signInFault)
        XCTAssertEqual(model.typed.account, account)
        XCTAssertEqual(model.typed.secretKey, secretKey)
        XCTAssertEqual(model.typed.password, "")
    }

    private func kit(for server: String) -> RecoveryKitView {
        RecoveryKitView(
            accountId: account, serverUrl: server, secretKey: Data(secretKey.utf8), recoveryKey: Data()
        )
    }

    func testLeavingTheAppKeepsTheStepAndClearsTheTypedSecrets() async {
        let vault = FakeVault()
        let model = await onSelfHosted(vault)
        model.logIn()
        type(into: model)

        model.sceneLeftForeground()

        XCTAssertEqual(model.phase, .signIn)
        XCTAssertEqual(model.typed, SignInDraft(account: account))
        XCTAssertEqual(model.server, selfHosted.serverUrl)
    }

    func testLeavingTheAppDuringTheBrowserStepDoesNotDropTheSignIn() async {
        let vault = existing()
        let model = model(vault)
        browser.during = { model.sceneLeftForeground() }

        await model.continueWithMoonstead()

        XCTAssertEqual(model.phase, .signIn)
        XCTAssertEqual(vault.returned.count, 1)
    }

    func testALockDuringASignInLeavesNoOpenVault() async {
        let vault = existing()
        let model = model(vault)
        await model.continueWithMoonstead()
        type(into: model)
        vault.during = {
            DispatchQueue.main.sync { MainActor.assumeIsolated { model.lock() } }
        }

        await model.openVault()

        XCTAssertEqual(model.phase, .locked, "a vault on the device led to a first-run screen")
        XCTAssertTrue(vault.locked)
    }

    func testAVaultOnTheDeviceNeverLeadsToWelcome() async {
        let vault = FakeVault(created: true)
        vault.enrolled = true
        let model = model(vault)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.linkedServerName)

        await model.continueWithMoonstead()
        model.changeInstance()
        model.logIn()
        model.createAccount()
        await model.cancelBrowser()
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(browser.pages.isEmpty)

        await model.unlock(password: password)
        XCTAssertEqual(model.phase, .open)
        XCTAssertTrue(vault.enrolled)
        XCTAssertTrue(vault.signUps.isEmpty)
        model.lock()
        XCTAssertEqual(model.phase, .locked)
    }

    func testUnlockNamesTheServerOfASyncedVaultOnly() {
        let vault = FakeVault(created: true)
        let model = model(vault)
        XCTAssertNil(model.linkedServerName)
        vault.linkedServer = builtInServerUrl()
        XCTAssertEqual(model.linkedServerName, "Moonstead")
        vault.linkedServer = "https://vault.example.com:8443"
        XCTAssertEqual(model.linkedServerName, "vault.example.com:8443")
    }
}
