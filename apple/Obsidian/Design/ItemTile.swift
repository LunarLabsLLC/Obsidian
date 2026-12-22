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
                .font(.system(size: size * 36 / 64, weight: .bold))
                .foregroundStyle(.white)
        }
        .frame(width: size, height: size)
        .clipShape(.rect(cornerRadius: size * 0.28))
        .accessibilityHidden(true)
    }
}

struct ItemTile: View {
    let item: ItemSummary
    let size: CGFloat

    var body: some View {
        if item.kind == "login" {
            ToneTile(title: item.title, key: item.host, size: size)
        } else {
            Tile(text: String(item.title.prefix(1)), size: size)
        }
    }
}
