#![allow(unsafe_code)]

use std::ptr::NonNull;
use std::sync::OnceLock;

use block2::RcBlock;
use objc2_app_kit::{NSWorkspace, NSWorkspaceWillSleepNotification};
use objc2_foundation::{NSDistributedNotificationCenter, NSNotification, NSString};
use tauri::AppHandle;

static TARGET: OnceLock<(AppHandle, fn(&AppHandle))> = OnceLock::new();

fn fire() {
    if let Some((app, on_lock)) = TARGET.get() {
        on_lock(app);
    }
}

pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    if TARGET.set((app.clone(), on_lock)).is_err() {
        return;
    }
    let handler = RcBlock::new(|_: NonNull<NSNotification>| fire());
    let screen_locked = NSString::from_str("com.apple.screenIsLocked");
    unsafe {
        NSDistributedNotificationCenter::defaultCenter()
            .addObserverForName_object_queue_usingBlock(Some(&screen_locked), None, None, &handler);
        NSWorkspace::sharedWorkspace()
            .notificationCenter()
            .addObserverForName_object_queue_usingBlock(
                Some(NSWorkspaceWillSleepNotification),
                None,
                None,
                &handler,
            );
    }
}
