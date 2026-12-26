import CryptoKit
import Foundation
import ObsidianVault

extension AppModel {
    var server: String { instance?.serverUrl ?? builtInServerUrl() }

    var usesMoonstead: Bool { instance == nil }

    var signingIn: Bool { phase == .browser || phase == .signIn || phase == .instance }

    var linkedServerName: String? { session.linkedServer.map(ServerName.shown) }

    var accountKit: AccountKit? {
        guard let secretKey = try? session.secretKey(), let accountId = try? session.accountId() else { return nil }
        return AccountKit(accountId: accountId, secretKey: String(decoding: secretKey, as: UTF8.self))
    }

    var canOpenVault: Bool { typed.filled(withAccount: !usesMoonstead) }

    func continueWithMoonstead() async {
        guard phase == .welcome, usesMoonstead else { return }
        clearFailures()
        await openBrowser(for: .enter)
    }

    func createAccount() {
        guard phase == .welcome, let instance else { return }
        toast = nil
        if instance.signupMode != .open {
            show(Messages.closedSignUp(instance.serverUrl), failure: true)
            return
        }
        startCreating()
    }

    func logIn() {
        guard phase == .welcome, !usesMoonstead else { return }
        toast = nil
        clearFailures()
        phase = .signIn
    }

    func changeInstance() {
        guard phase == .welcome else { return }
        toast = nil
        clearFailures()
        address = instance?.serverUrl ?? ""
        phase = .instance
    }

    func checkInstance() async {
        guard phase == .instance, candidate == nil, !busy else { return }
        clearFailures()
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.isEmpty else {
            fieldFailure = Messages.addressMissing
            return
        }
        let era = generation
        await work(era) { [session] in
            try session.check(server: address)
        } then: { [weak self] checked in
            guard let self, phase == .instance else { return }
            if checked.builtIn {
                useInstance(nil)
            } else {
                candidate = checked
            }
        } failed: { [weak self] error in
            guard let self, phase == .instance else { return }
            fieldFailure = Messages.addressRefused(error, address: address)
        }
    }

    func useInstance(_ chosen: CheckedServer?) {
        guard phase == .instance else { return }
        instance = chosen
        leaveSignIn()
    }

    func leaveSignIn() {
        dropBrowser()
        session.cancelSignIn()
        typed = SignInDraft()
        candidate = nil
        createsAccount = false
        clearFailures()
        if busy || session.exists { lock() }
        phase = session.exists ? .locked : .welcome
    }

    func openVault() async {
        guard phase == .signIn, !busy, canOpenVault else { return }
        clearFailures()
        let typed = typed
        let server = server
        let hosted = usesMoonstead
        guard let account = hosted ? "" : typed.accountId else {
            signInFault = .account(Messages.accountIdLength)
            return
        }
        let era = generation
        await work(era, opensVault: true) { [session] () -> Result<Void, Error> in
            Result {
                let secretKey = Data(typed.secretKey.utf8)
                if hosted {
                    try session.signInHosted(secretKey: secretKey, password: typed.password)
                } else {
                    _ = try session.signInServer(
                        serverUrl: server, accountId: account, secretKey: secretKey, password: typed.password
                    )
                }
            }
        } then: { [weak self] result in
            guard let self else { return }
            switch result {
            case .success:
                claim(era)
                self.typed = SignInDraft()
                await enterVault(era)
            case .failure(ObsidianError.SignInExpired) where hosted, .failure(ObsidianError.SignInOver) where hosted:
                await openBrowser(for: .openVault)
            case .failure(let error):
                if session.exists {
                    lock()
                } else {
                    signInFault = Messages.signInFault(error, server: server)
                }
            }
        }
    }

    func useKit(_ payload: Data) {
        guard phase == .signIn, !busy else { return }
        do {
            let kit = try session.readKit(payload)
            guard ServerName.host(of: kit.serverUrl) == ServerName.host(of: server) else {
                signInFault = .kit(Messages.kitOfAnotherServer(kit.serverUrl))
                return
            }
            clearFailures()
            typed.account = kit.accountId
            typed.secretKey = String(decoding: kit.secretKey, as: UTF8.self)
        } catch ObsidianError.KitForAnotherAccount {
            signInFault = .kit(Messages.kitOfAnotherAccount)
        } catch {
            signInFault = .kit(Messages.notAKit)
        }
    }

    func finishSignUp() async {
        guard let password = signUpPassword, !busy else { return }
        clearFailures()
        let era = generation
        guard let server = session.unfinishedSignUp else {
            await enterVault(era)
            return
        }
        let hosted = server == builtInServerUrl()
        await work(era, opensVault: true) { [session] () -> Result<Void, Error> in
            Result {
                let typed = password.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
                if session.isLocked { try session.unlock(password: typed) }
                let secretKey = try session.secretKey()
                if hosted {
                    try session.signUpHosted(secretKey: secretKey, password: typed)
                } else {
                    _ = try session.signUpServer(
                        serverUrl: server, email: nil, secretKey: secretKey, password: typed
                    )
                }
            }
        } then: { [weak self] result in
            guard let self, era == generation else { return }
            guard !session.isLocked else {
                lock()
                return
            }
            claim(era)
            switch result {
            case .success:
                createsAccount = false
                await enterVault(era)
            case .failure(ObsidianError.SignInExpired) where hosted, .failure(ObsidianError.SignInOver) where hosted:
                await openBrowser(for: .finishSignUp)
            case .failure(let error):
                await signUpFailed(Messages.signUpFailed(error, server: server), era: era)
            }
        }
    }

    private func signUpFailed(_ text: String, era: Int) async {
        if case .recoveryKey = phase {
            failure = text
            return
        }
        await enterVault(era)
        guard era == generation else { return }
        show(text, failure: true)
    }

    func openBrowser(for errand: BrowserErrand) async {
        self.errand = errand
        phase = .browser
        await askMoonstead()
    }

    func askMoonstead() async {
        guard phase == .browser else { return }
        dropBrowser()
        browserFailed = false
        let attempt = browserAttempt
        do {
            let page = try session.startSignIn()
            let opening = Task { try await browser(page) }
            browserWork = opening
            let returned = try await opening.value
            guard attempt == browserAttempt else { return }
            let account = try await Task.detached { [session] in
                try session.finishSignIn(returnUrl: Data(returned.absoluteString.utf8))
            }.value
            guard attempt == browserAttempt, phase == .browser else { return }
            await entered(account)
        } catch {
            guard attempt == browserAttempt, phase == .browser else { return }
            if case ObsidianError.SignInCancelled = error {
                await cancelBrowser()
            } else {
                browserFailed = true
            }
        }
    }

    func cancelBrowser() async {
        guard phase == .browser else { return }
        guard errand == .finishSignUp, !session.isLocked, !busy else {
            leaveSignIn()
            return
        }
        dropBrowser()
        session.cancelSignIn()
        await signUpFailed(Messages.signUpFailed(ObsidianError.SignInCancelled, server: builtInServerUrl()), era: generation)
    }

    private func entered(_ account: HostedAccount) async {
        if errand == .finishSignUp {
            guard !away else {
                lock()
                return
            }
            await finishSignUp()
            return
        }
        switch account {
        case .new:
            startCreating()
        case .existing:
            phase = .signIn
            if errand == .openVault, canOpenVault, !away { await openVault() }
        }
    }

    private func startCreating() {
        clearFailures()
        typed = SignInDraft()
        createsAccount = true
        phase = .creating
    }

    private func dropBrowser() {
        browserAttempt += 1
        browserWork?.cancel()
        browserWork = nil
    }

    static func systemBrowser(_ page: URL) async throws -> URL {
        #if os(iOS)
        return try await MoonsteadBrowser.open(page)
        #else
        throw ObsidianError.SignInUnavailable
        #endif
    }
}
