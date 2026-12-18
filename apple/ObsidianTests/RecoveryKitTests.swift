import Foundation
import ObsidianVault
import XCTest

private struct RecoveryKitVector: Decodable {
    let accountIdHex: String
    let server: String
    let payload: String

    enum CodingKeys: String, CodingKey {
        case accountIdHex = "account_id_hex"
        case server
        case payload
    }
}

final class RecoveryKitTests: XCTestCase {
    private func loadVector() throws -> RecoveryKitVector {
        let testFile = URL(fileURLWithPath: #filePath)
        let repoRoot = testFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vectorUrl = repoRoot.appendingPathComponent("spec/vectors/account/recovery-kit.json")
        let data = try Data(contentsOf: vectorUrl)
        return try JSONDecoder().decode(RecoveryKitVector.self, from: data)
    }

    func testRecoveryKitQrVectorRoundtripsThroughFfi() throws {
        let vector = try loadVector()
        let parsed = try parseRecoveryKitQr(payload: Data(vector.payload.utf8))
        XCTAssertEqual(parsed.accountId, vector.accountIdHex)
        XCTAssertEqual(parsed.serverUrl, vector.server)

        try verifySecretKey(secretKey: parsed.secretKey, accountId: vector.accountIdHex)

        let reformatted = try formatRecoveryKitQr(
            accountId: parsed.accountId,
            serverUrl: parsed.serverUrl,
            secretKey: parsed.secretKey,
            recoveryKey: parsed.recoveryKey
        )
        XCTAssertEqual(String(data: reformatted, encoding: .utf8), vector.payload)
    }

    func testRecoveryKitAndSecretKeyRejectInvalidInputs() throws {
        let vector = try loadVector()
        let parsed = try parseRecoveryKitQr(payload: Data(vector.payload.utf8))

        XCTAssertThrowsError(
            try verifySecretKey(
                secretKey: parsed.secretKey,
                accountId: "99999999999999999999999999999999"
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.InvalidInput)
        }

        XCTAssertThrowsError(
            try verifySecretKey(
                secretKey: Data("S2-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".utf8),
                accountId: vector.accountIdHex
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.Unsupported)
        }

        let unsupportedPayload = vector.payload.replacingOccurrences(
            of: "obsidian-kit:1?",
            with: "obsidian-kit:2?"
        )
        XCTAssertThrowsError(
            try parseRecoveryKitQr(payload: Data(unsupportedPayload.utf8))
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.Unsupported)
        }

        XCTAssertThrowsError(
            try parseRecoveryKitQr(payload: Data("not-a-recovery-kit".utf8))
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.InvalidInput)
        }
    }
}
