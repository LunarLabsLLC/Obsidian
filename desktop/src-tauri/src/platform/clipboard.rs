use zeroize::Zeroizing;

pub const CLEAR_AFTER_SECONDS: u32 = 30;

#[cfg(target_os = "linux")]
pub fn copy(text: Zeroizing<String>) {
    use std::cell::Cell;
    use std::rc::Rc;

    use gtk::{Clipboard, TargetEntry, TargetFlags, gdk, glib};

    struct Ownership(Rc<Cell<bool>>);

    impl Drop for Ownership {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    const HINT: u32 = 3;
    let clipboard = Clipboard::get(&gdk::SELECTION_CLIPBOARD);
    let targets = [
        TargetEntry::new("text/plain;charset=utf-8", TargetFlags::empty(), 0),
        TargetEntry::new("UTF8_STRING", TargetFlags::empty(), 1),
        TargetEntry::new("text/plain", TargetFlags::empty(), 2),
        TargetEntry::new("x-kde-passwordManagerHint", TargetFlags::empty(), HINT),
    ];
    let owned = Rc::new(Cell::new(true));
    let ownership = Ownership(owned.clone());
    clipboard.set_with_data(&targets, move |_, selection, info| {
        let _ = &ownership;
        if info == HINT {
            selection.set(&selection.target(), 8, b"secret");
        } else {
            selection.set_text(&text);
        }
    });
    glib::timeout_add_seconds_local_once(CLEAR_AFTER_SECONDS, move || {
        if owned.get() {
            clipboard.clear();
        }
    });
}

#[cfg(windows)]
pub fn copy(text: Zeroizing<String>) {
    use arboard::{Clipboard, SetExtWindows};
    let copied = Clipboard::new().and_then(|mut clipboard| {
        clipboard
            .set()
            .exclude_from_cloud()
            .exclude_from_history()
            .text(text.as_str())
    });
    if copied.is_err() {
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(u64::from(
            CLEAR_AFTER_SECONDS,
        )));
        if let Ok(mut clipboard) = Clipboard::new()
            && clipboard
                .get_text()
                .is_ok_and(|current| Zeroizing::new(current).as_str() == text.as_str())
        {
            let _ = clipboard.clear();
        }
    });
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn copy(_text: Zeroizing<String>) {}
