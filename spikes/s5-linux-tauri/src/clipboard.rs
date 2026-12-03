use std::cell::Cell;
use std::rc::Rc;

use gtk::gdk;
use gtk::glib;
use gtk::{Clipboard, TargetEntry, TargetFlags};
use zeroize::Zeroizing;

use crate::log;

const HINT_TARGET: &str = "x-kde-passwordManagerHint";

struct Ownership(Rc<Cell<bool>>);

impl Drop for Ownership {
    fn drop(&mut self) {
        self.0.set(false);
        log("clipboard-ownership-lost", "source released");
    }
}

pub fn copy(text: Zeroizing<String>, clear_after: u32) {
    let clipboard = Clipboard::get(&gdk::SELECTION_CLIPBOARD);
    let targets = [
        TargetEntry::new("text/plain;charset=utf-8", TargetFlags::empty(), 0),
        TargetEntry::new("UTF8_STRING", TargetFlags::empty(), 1),
        TargetEntry::new("text/plain", TargetFlags::empty(), 2),
        TargetEntry::new(HINT_TARGET, TargetFlags::empty(), 3),
    ];
    let owned = Rc::new(Cell::new(true));
    let ownership = Ownership(owned.clone());
    let accepted = clipboard.set_with_data(&targets, move |_, selection, info| {
        let _ = &ownership;
        let target = selection.target();
        if info == 3 {
            selection.set(&target, 8, b"secret");
        } else {
            selection.set_text(&text);
        }
        log("clipboard-served", format!("target={}", target.name()));
    });
    log(
        "clipboard-set",
        format!("accepted={accepted} clear_after_s={clear_after}"),
    );
    glib::timeout_add_seconds_local_once(clear_after, move || {
        if owned.get() {
            clipboard.clear();
            log("clipboard-cleared", "still owned the selection");
        } else {
            log(
                "clipboard-clear-skipped",
                "another client owns the selection",
            );
        }
    });
}
