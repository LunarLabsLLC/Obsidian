#if os(iOS)
import SwiftUI
import UIKit

extension IconGlyph {
    @MainActor
    var menuIcon: Image {
        let side = UIFontMetrics.default.scaledValue(for: Size.icon)
        let scale = side / Self.grid
        let shape = outline.applying(CGAffineTransform(scaleX: scale, y: scale)).cgPath
        let image = UIGraphicsImageRenderer(size: CGSize(width: side, height: side)).image { canvas in
            canvas.cgContext.addPath(shape)
            canvas.cgContext.fillPath()
        }
        return Image(uiImage: image.withRenderingMode(.alwaysTemplate))
    }
}
#endif
