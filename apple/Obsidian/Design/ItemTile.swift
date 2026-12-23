import ObsidianVault
import SwiftUI

enum LoginTone {
    static let pairs: [(back: Color, front: Color)] = [
        (.hex(0x28478B), .hex(0x365FC0)),
        (.hex(0x403476), .hex(0x5C4D98)),
        (.hex(0x155768), .hex(0x217084)),
        (.hex(0x3D445D), .hex(0x5C6484)),
    ]

    static func index(host: String?, title: String) -> Int {
        let name = (host.flatMap { $0.isEmpty ? nil : $0 } ?? title).lowercased()
        let hash = name.unicodeScalars.reduce(UInt32(0)) { $0 &* 31 &+ $1.value }
        return Int(hash % UInt32(pairs.count))
    }
}

enum LoginPicture: String, CaseIterable {
    case mail, code, shop, bank, works, video

    private var words: String {
        switch self {
        case .mail: "(e?mail|webmail|gmail|outlook|hotmail|proton|protonmail|fastmail|yahoo|inbox)"
        case .code: "(git|github|gitlab|gitea|forgejo|codeberg|bitbucket|forge|sourcehut)"
        case .shop: "(shop|store|market|amazon|ebay|etsy|shopify|aliexpress)"
        case .bank: "(.*bank|banking|bankof.*|paypal|revolut|monzo|wise|chase|hsbc|barclays)"
        case .works: "(works?|workspace|workday)"
        case .video: "(tv|video|streaming|stream|netflix|youtube|twitch|hulu|disneyplus|vimeo)"
        }
    }

    var asset: String { "Tile" + rawValue.capitalized }

    static func matching(host: String?) -> LoginPicture? {
        let words = (host ?? "").lowercased().split { $0 == "." || $0 == "-" }
        return allCases.first { kind in
            words.contains { $0.range(of: "^\(kind.words)$", options: .regularExpression) != nil }
        }
    }
}

struct TileFold: Shape {
    func path(in rect: CGRect) -> Path {
        Path { path in
            path.move(to: .zero)
            path.addLine(to: CGPoint(x: 64, y: 0))
            path.addLine(to: CGPoint(x: 64, y: 23))
            path.addCurve(to: CGPoint(x: 0, y: 49), control1: CGPoint(x: 42, y: 44), control2: CGPoint(x: 25, y: 28))
            path.closeSubpath()
        }
        .applying(CGAffineTransform(scaleX: rect.width / 64, y: rect.height / 64))
        .offsetBy(dx: rect.minX, dy: rect.minY)
    }
}

struct ToneTile: View {
    let title: String
    let key: String?
    let size: CGFloat

    private var initial: String {
        title.trimmingCharacters(in: .whitespacesAndNewlines).first.map { String($0).uppercased() } ?? "?"
    }

    var body: some View {
        let tone = LoginTone.pairs[LoginTone.index(host: key, title: title)]
        ZStack {
            tone.back
            TileFold().fill(tone.front)
            Text(initial)
                .font(Font(PlatformFont.app(size: size * 36 / 64, weight: .bold) as CTFont))
                .foregroundStyle(.white)
        }
        .frame(width: size, height: size)
        .clipShape(.rect(cornerRadius: size * 0.28))
        .accessibilityHidden(true)
    }
}

struct ItemTile: View {
    var kind = "login"
    let title: String
    let host: String?
    let size: CGFloat
    @Environment(\.palette) private var palette

    private var glyph: IconGlyph {
        switch kind {
        case "password": .fieldPassword
        case "note": .itemNote
        case "card": .itemCard
        case "identity": .itemIdentity
        case "wifi": .itemWifi
        case "alias": .fieldEmail
        case "passkey": .itemPasskey
        case "document": .itemDocument
        case "ssh-key": .itemSshKey
        case "api-credential": .itemApiCredential
        case "database": .itemDatabase
        case "server": .itemServer
        case "env-file": .itemEnv
        case "certificate": .itemCertificate
        case "license": .itemLicence
        case "recovery-codes": .itemRecoveryCodes
        case "crypto-wallet": .itemCryptoPhrase
        default: .itemCustom
        }
    }

    var body: some View {
        if kind != "login" {
            let database = kind == "database"
            Icon(glyph, size: size / 2)
                .foregroundStyle(database ? palette.databaseTileText : palette.neutralText)
                .frame(width: size, height: size)
                .background(database ? palette.databaseTile : palette.neutralSurface, in: .rect(cornerRadius: size * 0.28))
                .accessibilityHidden(true)
        } else if let picture = LoginPicture.matching(host: host) {
            Image(picture.asset)
                .resizable()
                .frame(width: size, height: size)
                .clipShape(.rect(cornerRadius: size * 0.28))
                .accessibilityHidden(true)
        } else {
            ToneTile(title: title, key: host, size: size)
        }
    }
}

extension ItemTile {
    init(item: ItemSummary, size: CGFloat) {
        self.init(kind: item.kind, title: item.title, host: item.host, size: size)
    }
}
