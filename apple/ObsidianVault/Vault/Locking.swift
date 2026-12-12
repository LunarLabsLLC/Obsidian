import Combine
import Foundation

#if os(iOS)
import UIKit
#else
import AppKit
#endif

public enum Locking {
    public static var deviceLocked: AnyPublisher<Notification, Never> {
        #if os(iOS)
        NotificationCenter.default
            .publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)
            .eraseToAnyPublisher()
        #else
        let workspace = NSWorkspace.shared.notificationCenter
        return DistributedNotificationCenter.default()
            .publisher(for: Notification.Name("com.apple.screenIsLocked"))
            .merge(with: workspace.publisher(for: NSWorkspace.screensDidSleepNotification))
            .merge(with: workspace.publisher(for: NSWorkspace.sessionDidResignActiveNotification))
            .eraseToAnyPublisher()
        #endif
    }
}
