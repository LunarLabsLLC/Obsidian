import Foundation

#if os(iOS)
import UIKit
import UniformTypeIdentifiers
#else
import AppKit
#endif

public enum Clipboard {
    public static let clearAfter: TimeInterval = 30

    public static func copy(_ secret: String) {
        #if os(iOS)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: secret]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(clearAfter)]
        )
        #else
        let board = NSPasteboard.general
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        board.declareTypes([.string, concealed], owner: nil)
        board.setString(secret, forType: .string)
        board.setString(secret, forType: concealed)
        let copied = board.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + clearAfter) {
            if board.changeCount == copied {
                board.clearContents()
            }
        }
        #endif
    }
}
