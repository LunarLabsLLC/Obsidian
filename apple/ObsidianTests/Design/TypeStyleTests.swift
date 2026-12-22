import CoreText
import XCTest

@testable import Obsidian

final class TypeStyleTests: XCTestCase {
    func testEveryTextStyleResolvesToInterAndSecretsStayMonospaced() {
        for style in TypeStyle.allCases {
            for bold in [false, true] {
                let font = style.font(size: style.spec.size, bold: bold)
                XCTAssertEqual(font.familyName == "Inter", !style.spec.mono, "\(style) resolved to \(font.fontName)")
                XCTAssertEqual(font.pointSize, style.spec.size, accuracy: 0.01, "\(style)")
            }
        }
    }

    func testEachWeightUsesItsOwnFaceAndBoldTextIsHeavier() {
        XCTAssertEqual(TypeStyle.body.font(size: 14).fontName, "Inter-Regular")
        XCTAssertEqual(TypeStyle.value.font(size: 17).fontName, "Inter-Medium")
        XCTAssertEqual(TypeStyle.action.font(size: 17).fontName, "Inter-SemiBold")
        XCTAssertEqual(TypeStyle.pageTitle.font(size: 26).fontName, "Inter-Bold")
        XCTAssertEqual(TypeStyle.rowTitle.font(size: 17, weight: .bold).fontName, "Inter-Bold")
        XCTAssertEqual(TypeStyle.body.font(size: 14, bold: true).fontName, "Inter-SemiBold")
        XCTAssertEqual(TypeStyle.value.font(size: 17, bold: true).fontName, "Inter-Bold")
    }

    func testTheFontLicenceShipsWithTheApp() {
        XCTAssertNotNil(Bundle.main.url(forResource: "Inter-OFL", withExtension: "txt"))
    }
}
