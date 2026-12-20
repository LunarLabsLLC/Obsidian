#[cfg(target_os = "linux")]
pub mod ipc;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use linux::{
    GlobalShortcuts, OpenObsidianStatus, ParentHint, SETUP, SessionState, ShortcutBindingError,
    ShortcutSetup,
};

#[cfg(not(target_os = "linux"))]
pub struct GlobalShortcuts;

#[cfg(not(target_os = "linux"))]
impl GlobalShortcuts {
    pub fn start(_: &tauri::AppHandle) {}

    pub fn shutdown(_: &tauri::AppHandle) {}
}

#[cfg(not(target_os = "linux"))]
pub struct ShortcutSetup;

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub enum ShortcutBindingError {
    Unsupported,
}
