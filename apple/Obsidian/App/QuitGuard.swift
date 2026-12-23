#if os(macOS)
import AppKit

final class QuitGuard: NSObject, NSApplicationDelegate {
    var model: AppModel?

    func applicationShouldTerminate(_: NSApplication) -> NSApplication.TerminateReply {
        guard model?.draftChanged == true else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = "Discard your changes?"
        alert.informativeText = "What you typed here has not been saved."
        alert.addButton(withTitle: "Keep editing")
        alert.addButton(withTitle: "Discard changes").hasDestructiveAction = true
        return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
    }
}
#endif
