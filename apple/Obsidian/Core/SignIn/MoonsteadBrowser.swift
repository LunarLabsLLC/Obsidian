#if os(iOS)
import AuthenticationServices
import ObsidianVault
import UIKit

@MainActor
final class MoonsteadBrowser: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var waiting: CheckedContinuation<URL, Error>?

    static func open(_ page: URL) async throws -> URL {
        let browser = MoonsteadBrowser()
        return try await withTaskCancellationHandler {
            try await browser.run(page)
        } onCancel: {
            Task { @MainActor in
                browser.session?.cancel()
                browser.finish(.failure(ObsidianError.SignInCancelled))
            }
        }
    }

    private func run(_ page: URL) async throws -> URL {
        try Task.checkCancellation()
        return try await withCheckedThrowingContinuation { continuation in
            waiting = continuation
            let session = ASWebAuthenticationSession(
                url: page,
                callback: .https(host: "portal.lunarlabs.dev", path: "/connect/obsidian/done")
            ) { returned, error in
                let result: Result<URL, Error> = returned.map { .success($0) } ?? .failure(Self.reason(error))
                Task { @MainActor in self.finish(result) }
            }
            session.presentationContextProvider = self
            self.session = session
            if !session.start() { finish(.failure(ObsidianError.SignInUnavailable)) }
        }
    }

    private func finish(_ result: Result<URL, Error>) {
        waiting?.resume(with: result)
        waiting = nil
        session = nil
    }

    nonisolated static func reason(_ error: Error?) -> ObsidianError {
        guard let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin,
              (error as NSError).userInfo[NSLocalizedFailureReasonErrorKey] == nil
        else { return .SignInUnavailable }
        return .SignInCancelled
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
        return scene?.keyWindow ?? ASPresentationAnchor()
    }
}
#endif