use std::sync::{Mutex, MutexGuard};

use serde::Serialize;
use tauri::AppHandle;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub enum Registration {
    Unknown,
    Registered,
    Unavailable,
    Unregistered,
}

impl Registration {
    #[cfg(any(windows, test))]
    fn of<T, E>(result: &Result<T, E>) -> Self {
        if result.is_ok() {
            Self::Registered
        } else {
            Self::Unavailable
        }
    }

    #[cfg(any(windows, target_os = "linux", test))]
    fn ended(self) -> Self {
        match self {
            Self::Registered | Self::Unregistered => Self::Unregistered,
            Self::Unknown | Self::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Watchers {
    pub session_lock: Registration,
    pub suspend: Registration,
}

static WATCHERS: Mutex<Watchers> = Mutex::new(Watchers {
    session_lock: Registration::Unknown,
    suspend: Registration::Unknown,
});

fn current() -> MutexGuard<'static, Watchers> {
    WATCHERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn watchers() -> Watchers {
    *current()
}

pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    #[cfg(target_os = "linux")]
    linux::start(app, on_lock);
    #[cfg(windows)]
    windows::start(app, on_lock);
    #[cfg(target_os = "macos")]
    macos::start(app, on_lock);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let _ = (app, on_lock);
}

#[cfg(test)]
mod tests {
    use super::{Registration, Watchers};

    #[test]
    fn each_capability_reports_its_own_registration() {
        let mut watchers = Watchers {
            session_lock: Registration::Unknown,
            suspend: Registration::Unknown,
        };
        watchers.suspend = Registration::of(&Ok::<(), ()>(()));
        watchers.session_lock = Registration::of(&Err::<(), ()>(()));
        assert_eq!(
            serde_json::to_value(watchers).unwrap(),
            serde_json::json!({ "sessionLock": "unavailable", "suspend": "registered" })
        );
    }

    #[test]
    fn a_listener_that_stops_after_registering_is_unregistered() {
        assert_eq!(Registration::Registered.ended(), Registration::Unregistered);
        assert_eq!(
            Registration::Unregistered.ended(),
            Registration::Unregistered
        );
    }

    #[test]
    fn a_listener_that_stops_before_registering_is_unavailable() {
        assert_eq!(Registration::Unknown.ended(), Registration::Unavailable);
        assert_eq!(Registration::Unavailable.ended(), Registration::Unavailable);
    }
}
