#if os(iOS)
import AuthenticationServices
import ObsidianVault
import XCTest

@testable import Obsidian

final class MoonsteadBrowserTests: XCTestCase {
    private func error(_ userInfo: [String: Any]) -> Error {
        NSError(
            domain: ASWebAuthenticationSessionErrorDomain,
            code: ASWebAuthenticationSessionError.Code.canceledLogin.rawValue,
            userInfo: userInfo
        )
    }

    func testOnlyAClosedBrowserCountsAsCancelled() {
        XCTAssertEqual(MoonsteadBrowser.reason(error([:])), .SignInCancelled)
        XCTAssertEqual(
            MoonsteadBrowser.reason(error([NSLocalizedFailureReasonErrorKey: "The app is not associated"])),
            .SignInUnavailable
        )
        XCTAssertEqual(MoonsteadBrowser.reason(nil), .SignInUnavailable)
    }
}
#endif
