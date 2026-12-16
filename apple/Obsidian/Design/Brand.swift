import SwiftUI

struct Padlock: View {
    let size: CGFloat
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            piece("PadlockShackle")
            piece("PadlockBody")
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private func piece(_ name: String) -> some View {
        Image(name)
            .resizable()
            .scaledToFit()
            .foregroundStyle(gradient)
    }

    private var gradient: LinearGradient {
        let colors: [UInt32] = scheme == .dark
            ? [0xE6D3FF, 0xB184FF, 0x8446EA, 0x5A22B4]
            : [0xD6B8FF, 0x9456F0, 0x5E22B8, 0x2C0B62]
        return LinearGradient(
            stops: zip(colors, [0, 0.32, 0.63, 1] as [CGFloat]).map { Gradient.Stop(color: .hex($0), location: $1) },
            startPoint: UnitPoint(x: 181.0 / 512, y: 16.0 / 512),
            endPoint: UnitPoint(x: 331.0 / 512, y: 486.0 / 512)
        )
    }
}

struct Wordmark: View {
    let width: CGFloat
    var label = "Obsidian"

    var body: some View {
        Image("Wordmark")
            .resizable()
            .scaledToFit()
            .frame(width: width)
            .accessibilityLabel(label)
            .accessibilityAddTraits(.isHeader)
    }
}

struct Fold: Shape {
    let edge: CGFloat
    let control1: CGPoint
    let control2: CGPoint
    let depth: CGFloat

    func path(in rect: CGRect) -> Path {
        Path { path in
            path.move(to: .zero)
            path.addLine(to: CGPoint(x: edge, y: 0))
            path.addCurve(to: CGPoint(x: 0, y: depth), control1: control1, control2: control2)
            path.closeSubpath()
        }
        .applying(CGAffineTransform(scaleX: rect.width / 720, y: rect.height / 500))
        .offsetBy(dx: rect.minX, dy: rect.minY)
    }
}

struct Folds: View {
    static let layers: [(color: UInt32, fold: Fold)] = [
        (0xC9AAFF, Fold(edge: 720, control1: CGPoint(x: 480, y: 256), control2: CGPoint(x: 183, y: 55), depth: 500)),
        (0x8A4FE0, Fold(edge: 630, control1: CGPoint(x: 440, y: 213), control2: CGPoint(x: 147, y: 77), depth: 410)),
        (0x5A24AE, Fold(edge: 560, control1: CGPoint(x: 363, y: 200), control2: CGPoint(x: 116, y: 100), depth: 336)),
        (0x35127A, Fold(edge: 482, control1: CGPoint(x: 368, y: 131), control2: CGPoint(x: 116, y: 94), depth: 271)),
        (0x180638, Fold(edge: 410, control1: CGPoint(x: 289, y: 96), control2: CGPoint(x: 97, y: 81), depth: 207))
    ]

    var body: some View {
        ZStack {
            ForEach(Self.layers.indices, id: \.self) { index in
                Self.layers[index].fold.fill(Color.hex(Self.layers[index].color))
            }
        }
        .accessibilityHidden(true)
    }
}

struct Seam: Shape {
    func path(in rect: CGRect) -> Path {
        Path { path in
            path.move(to: CGPoint(x: 12, y: 0))
            path.addLine(to: CGPoint(x: 48, y: 0))
            path.addLine(to: CGPoint(x: 48, y: 44))
            path.addLine(to: CGPoint(x: 0, y: 44))
            path.addCurve(to: CGPoint(x: 12, y: 0), control1: CGPoint(x: 11, y: 30), control2: CGPoint(x: 2, y: 15))
            path.closeSubpath()
        }
        .applying(CGAffineTransform(scaleX: rect.width / 48, y: rect.height / 44))
        .offsetBy(dx: rect.minX, dy: rect.minY)
    }
}
