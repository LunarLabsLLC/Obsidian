import CoreText
import XCTest

@testable import Obsidian

final class TypeStyleTests: XCTestCase {
    func testEveryTextStyleResolvesToInterAndSecretsToJetBrainsMono() {
        for style in TypeStyle.allCases where style != .fileName {
            for bold in [false, true] {
                let font = style.font(size: style.spec.size, bold: bold)
                let family = style.spec.mono ? "JetBrains Mono" : "Inter"
                XCTAssertEqual(font.familyName, family, "\(style) resolved to \(font.fontName)")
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

    func testSecretsShowEveryCharacterOnItsOwn() throws {
        let joining = ["!=", "->", "==", "||", "www", "0xFF"]
        let plain = try XCTUnwrap(PlatformFont(name: "JetBrainsMono-Regular", size: 60))
        XCTAssertNotEqual(glyphs("!=", plain), glyphs("!", plain) + glyphs("=", plain))
        for style in TypeStyle.allCases where style.spec.mono && style != .fileName {
            for bold in [false, true] {
                let font = style.font(size: 60, bold: bold)
                for text in joining {
                    let separate = text.flatMap { glyphs(String($0), font) }
                    XCTAssertEqual(glyphs(text, font), separate, "\(style) joined \(text)")
                }
                XCTAssertEqual(Set("0O1lI".map { glyphs(String($0), font) }).count, 5, "\(style)")
                XCTAssertEqual(shapes("O", font), 2, "\(style)")
                XCTAssertEqual(shapes("0", font), 3, "\(style) has no mark in its zero")
            }
        }
    }

    func testSecretsKeepTheirWeightAndGrowWithTheText() {
        let weights: [(TypeStyle, Bool, Int)] = [
            (.secret, false, 400), (.secret, true, 600),
            (.keyText, false, 500), (.keyText, true, 700),
            (.lastFour, false, 600), (.lastFour, true, 700),
        ]
        for (style, bold, weight) in weights {
            for size in [style.spec.size, style.spec.size * 3] {
                let font = style.font(size: size, bold: bold)
                let variation = CTFontCopyVariation(font as CTFont) as? [Int: Double]
                XCTAssertEqual(Int(variation?[0x7767_6874] ?? 400), weight, "\(style)")
                XCTAssertEqual(font.pointSize, size, accuracy: 0.01, "\(style)")
            }
        }
    }

    func testBackupFileNamesUseTheSystemFont() {
        for (bold, weight) in [(false, PlatformFont.Weight.regular), (true, .semibold)] {
            let font = TypeStyle.fileName.font(size: 14, bold: bold)
            XCTAssertEqual(font, .monospacedSystemFont(ofSize: 14, weight: weight))
        }
    }

    func testTheFontLicencesShipWithTheApp() {
        for licence in ["Inter-OFL", "JetBrainsMono-OFL"] {
            XCTAssertNotNil(Bundle.main.url(forResource: licence, withExtension: "txt"), licence)
        }
    }

    private func glyphs(_ text: String, _ font: PlatformFont) -> [CGGlyph] {
        let key = NSAttributedString.Key(kCTFontAttributeName as String)
        let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: [key: font]))
        return (CTLineGetGlyphRuns(line) as! [CTRun]).flatMap { run -> [CGGlyph] in
            var glyphs = [CGGlyph](repeating: 0, count: CTRunGetGlyphCount(run))
            CTRunGetGlyphs(run, CFRange(location: 0, length: 0), &glyphs)
            return glyphs
        }
    }

    private func shapes(_ text: String, _ font: PlatformFont) -> Int {
        var count = 0
        for glyph in glyphs(text, font) {
            CTFontCreatePathForGlyph(font as CTFont, glyph, nil)?.applyWithBlock { element in
                if element.pointee.type == .moveToPoint { count += 1 }
            }
        }
        return count
    }
}
