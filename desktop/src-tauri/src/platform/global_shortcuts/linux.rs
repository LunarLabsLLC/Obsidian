use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use obsidian_portal::{
    Action, Activation, Control, Error, OPEN_OBSIDIAN_DESCRIPTION, OPEN_OBSIDIAN_ID, Shortcuts,
    Stop, worker,
};
use serde::Serialize;
use tauri::async_runtime::JoinHandle;
use tauri::{AppHandle, Manager};
use tokio::sync::watch;

use crate::platform::window;

pub struct ShortcutSetup {
    pub open_obsidian_id: &'static str,
    pub open_obsidian_description: &'static str,
}

pub const SETUP: ShortcutSetup = ShortcutSetup {
    open_obsidian_id: OPEN_OBSIDIAN_ID,
    open_obsidian_description: OPEN_OBSIDIAN_DESCRIPTION,
};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SessionState {
    Ended,
    Starting,
    Active,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ParentHint {
    Unknown,
    MissingWindow,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OpenObsidianStatus {
    pub action_id: &'static str,
    pub action_description: &'static str,
    pub session: SessionState,
    pub saved_trigger: Option<String>,
    pub bind_attempted: bool,
    pub settings_flow: bool,
    pub parent: ParentHint,
}

pub struct GlobalShortcuts {
    inner: Mutex<Option<Session>>,
    settings_flow: AtomicBool,
}

struct Session {
    control: Control,
    stop: Stop,
    metadata: watch::Receiver<Option<Shortcuts>>,
    worker: JoinHandle<Result<(), Error>>,
    bind_attempted: AtomicBool,
}

impl GlobalShortcuts {
    pub fn start(app: &AppHandle) {
        let _ = Self::install_session(app);
    }

    pub fn shutdown(app: &AppHandle) {
        let Some(state) = app.try_state::<Self>() else {
            return;
        };
        if let Ok(mut guard) = state.inner.lock()
            && let Some(session) = guard.take()
        {
            session.stop.end();
        }
        state.settings_flow.store(false, Ordering::Release);
    }

    pub fn admit_settings(&self) {
        self.settings_flow.store(true, Ordering::Release);
    }

    pub fn release_settings(&self) {
        self.settings_flow.store(false, Ordering::Release);
    }

    pub fn settings_flow_active(&self) -> bool {
        self.settings_flow.load(Ordering::Acquire)
    }

    pub fn status(&self, app: &AppHandle) -> OpenObsidianStatus {
        let parent = if app.get_webview_window("main").is_some() {
            ParentHint::Unknown
        } else {
            ParentHint::MissingWindow
        };
        let guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return OpenObsidianStatus {
                    action_id: SETUP.open_obsidian_id,
                    action_description: SETUP.open_obsidian_description,
                    session: SessionState::Ended,
                    saved_trigger: None,
                    bind_attempted: false,
                    settings_flow: self.settings_flow_active(),
                    parent,
                };
            }
        };
        let Some(session) = guard.as_ref() else {
            return OpenObsidianStatus {
                action_id: SETUP.open_obsidian_id,
                action_description: SETUP.open_obsidian_description,
                session: SessionState::Ended,
                saved_trigger: None,
                bind_attempted: false,
                settings_flow: self.settings_flow_active(),
                parent,
            };
        };
        let (session_state, saved_trigger) = shortcut_status(&session.metadata);
        OpenObsidianStatus {
            action_id: SETUP.open_obsidian_id,
            action_description: SETUP.open_obsidian_description,
            session: session_state,
            saved_trigger,
            bind_attempted: session.bind_attempted.load(Ordering::Acquire),
            settings_flow: self.settings_flow_active(),
            parent,
        }
    }

    pub async fn bind_open_obsidian(&self, app: &AppHandle) -> Result<(), ShortcutBindingError> {
        let parent = window::parent_window(app).await?;
        let control = {
            let guard = self.inner.lock().map_err(|_| ShortcutBindingError::Ended)?;
            let session = guard.as_ref().ok_or(ShortcutBindingError::Ended)?;
            session.bind_attempted.store(true, Ordering::Release);
            session.control.clone()
        };
        control
            .bind_after_user_request(parent)
            .await
            .map_err(ShortcutBindingError::from)
    }

    pub async fn replace_portal_session_from_user_action(
        &self,
        app: &AppHandle,
    ) -> Result<(), ShortcutBindingError> {
        let ended = {
            let mut guard = self.inner.lock().map_err(|_| ShortcutBindingError::Ended)?;
            guard.take()
        };
        if let Some(session) = ended {
            session.stop.end();
            let _ = session.worker.await;
        }
        Self::install_session(app).map_err(|()| ShortcutBindingError::Ended)
    }

    fn install_session(app: &AppHandle) -> Result<(), ()> {
        let foreground = app.clone();
        let on_activation = move |activation: Activation| {
            let app = foreground.clone();
            let token = activation.token.clone();
            let time = activation.timestamp;
            let dispatch = app.clone();
            let _ = app.run_on_main_thread(move || {
                window::raise_main(&dispatch, token.as_deref(), Some(time));
            });
        };
        let (control, stop, metadata, run) = worker(
            Action {
                id: OPEN_OBSIDIAN_ID.into(),
                description: OPEN_OBSIDIAN_DESCRIPTION.into(),
            },
            on_activation,
        );
        let worker = tauri::async_runtime::spawn(run);
        let session = Session {
            control,
            stop,
            metadata,
            worker,
            bind_attempted: AtomicBool::new(false),
        };
        if let Some(state) = app.try_state::<Self>() {
            let mut guard = state.inner.lock().map_err(|_| ())?;
            *guard = Some(session);
        } else {
            app.manage(Self {
                inner: Mutex::new(Some(session)),
                settings_flow: AtomicBool::new(false),
            });
        }
        Ok(())
    }
}

fn shortcut_status(
    metadata: &watch::Receiver<Option<Shortcuts>>,
) -> (SessionState, Option<String>) {
    let shortcuts = metadata.borrow();
    if metadata.has_changed().is_err() {
        return (SessionState::Ended, None);
    }
    match shortcuts.as_ref() {
        Some(shortcuts) => (
            SessionState::Active,
            saved_trigger_for_open_obsidian(shortcuts),
        ),
        None => (SessionState::Starting, None),
    }
}

fn saved_trigger_for_open_obsidian(shortcuts: &Shortcuts) -> Option<String> {
    let (_, options) = shortcuts.iter().find(|(id, _)| id == OPEN_OBSIDIAN_ID)?;
    let variant = options.get("trigger_description")?;
    String::try_from(variant.try_clone().ok()?).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutBindingError {
    Ended,
    Busy,
    Unsupported,
    Cancelled,
    Refused,
    BindAlreadyAttempted,
    PortalFailure(u32),
    InvalidReply,
    TimedOut,
    MissingParent,
    WaylandParentFailed,
    Internal,
}

impl ShortcutBindingError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ended => "ended",
            Self::Busy => "busy",
            Self::Unsupported => "unsupported",
            Self::Cancelled => "cancelled",
            Self::Refused => "refused",
            Self::BindAlreadyAttempted => "bind-already-attempted",
            Self::PortalFailure(_) => "portal-failure",
            Self::InvalidReply => "invalid-reply",
            Self::TimedOut => "timed-out",
            Self::MissingParent => "missing-parent",
            Self::WaylandParentFailed => "wayland-parent-failed",
            Self::Internal => "internal",
        }
    }
}

impl From<Error> for ShortcutBindingError {
    fn from(error: Error) -> Self {
        match error {
            Error::Busy => Self::Busy,
            Error::Unsupported => Self::Unsupported,
            Error::Cancelled => Self::Cancelled,
            Error::Refused => Self::Refused,
            Error::BindAlreadyAttempted => Self::BindAlreadyAttempted,
            Error::Ended => Self::Ended,
            Error::PortalFailure(code) => Self::PortalFailure(code),
            Error::InvalidReply => Self::InvalidReply,
            Error::TimedOut => Self::TimedOut,
            Error::Random(_) | Error::Bus(_) => Self::Internal,
        }
    }
}

impl From<window::ParentWindowError> for ShortcutBindingError {
    fn from(error: window::ParentWindowError) -> Self {
        match error {
            window::ParentWindowError::MissingWindow => Self::MissingParent,
            window::ParentWindowError::UnsupportedDisplay
            | window::ParentWindowError::WaylandExportFailed => Self::WaylandParentFailed,
        }
    }
}

pub fn trusted_webview_label(label: &str) -> bool {
    label == "main"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_main_webview_label_is_trusted() {
        assert!(trusted_webview_label("main"));
        assert!(!trusted_webview_label("preview"));
        assert!(!trusted_webview_label(""));
    }

    #[test]
    fn a_stopped_worker_does_not_report_cached_shortcut_metadata() {
        let (sender, receiver) = watch::channel(None);
        assert_eq!(shortcut_status(&receiver), (SessionState::Starting, None));
        sender.send(Some(Shortcuts::new())).unwrap();
        assert_eq!(shortcut_status(&receiver), (SessionState::Active, None));
        drop(sender);
        assert_eq!(shortcut_status(&receiver), (SessionState::Ended, None));
    }

    #[test]
    fn settings_flow_admission_toggles_explicit_setup_gate() {
        let shortcuts = GlobalShortcuts {
            inner: Mutex::new(None),
            settings_flow: AtomicBool::new(false),
        };
        assert!(!shortcuts.settings_flow_active());
        shortcuts.admit_settings();
        assert!(shortcuts.settings_flow_active());
        shortcuts.release_settings();
        assert!(!shortcuts.settings_flow_active());
    }
}
