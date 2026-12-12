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
        DistributedNotificationCenter.default()
            .publisher(for: Notification.Name("com.apple.screenIsLocked"))
            .merge(with: NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.screensDidSleepNotification))
            .eraseToAnyPublisher()
        #endif
    }
}
