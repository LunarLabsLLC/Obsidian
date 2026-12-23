import SwiftUI

struct LengthSlider: View {
    @Binding var length: Int
    @Environment(\.palette) private var palette
    private let range = PasswordGenerator.Options.lengths

    var body: some View {
        GeometryReader { proxy in
            let travel = max(1, proxy.size.width - Size.thumb)
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(palette.borderStrong)
                    .frame(height: Space.x4)
                Circle()
                    .fill(palette.accent)
                    .frame(width: Size.thumb, height: Size.thumb)
                    .offset(x: travel * CGFloat(length - range.lowerBound) / CGFloat(range.count - 1))
            }
            .frame(maxHeight: .infinity)
            .contentShape(.rect)
            .gesture(
                DragGesture(minimumDistance: 0).onChanged { drag in
                    length = Self.length(at: (drag.location.x - Size.thumb / 2) / travel)
                }
            )
        }
        .frame(height: Size.touch)
        .environment(\.layoutDirection, .leftToRight)
        .accessibilityRepresentation {
            Slider(
                value: Binding(get: { Double(length) }, set: { length = Int($0.rounded()) }),
                in: Double(range.lowerBound)...Double(range.upperBound),
                step: 1
            ) {
                Text("Password length")
            }
            .accessibilityValue("\(length)")
        }
    }

    static func length(at fraction: CGFloat) -> Int {
        let range = PasswordGenerator.Options.lengths
        return range.lowerBound + Int((min(1, max(0, fraction)) * CGFloat(range.count - 1)).rounded())
    }
}
