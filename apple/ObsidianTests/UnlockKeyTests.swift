import LocalAuthentication
import ObsidianVault
import XCTest

final class UnlockKeyTests: XCTestCase {
    private let keys = UnlockKeyStore(service: "gg.scala.obsidian.tests.keys")

    override func tearDown() {
        keys.remove()
    }

    func testABiometricUnlockKeyIsKeptInTheKeychain() throws {
        guard let biometry = Biometry.available() else {
            throw XCTSkip("this device has no enrolled biometrics")
        }
        XCTAssertFalse(biometry.name.isEmpty)
        let key = try keys.create()
        guard case .wrapping(let wrapping) = key else {
            return XCTFail("the unlock key is not a wrapping key")
        }
        XCTAssertEqual(try wrapping.protectionLevel(), .keychain)
        let wrapped = try wrapping.wrap(aad: Data("aad".utf8), key: Data(repeating: 7, count: 32))
        XCTAssertNotEqual(wrapped, Data(repeating: 7, count: 32))
        XCTAssertEqual(try wrapping.unwrap(aad: Data("aad".utf8), wrapped: wrapped), Data(repeating: 7, count: 32))
        XCTAssertThrowsError(try wrapping.unwrap(aad: Data("other".utf8), wrapped: wrapped))
    }
}
