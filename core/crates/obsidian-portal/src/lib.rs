pub const OPEN_OBSIDIAN_ID: &str = "open-obsidian";
pub const OPEN_OBSIDIAN_DESCRIPTION: &str = "Open Obsidian";

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{Action, Activation, Control, Error, Shortcuts, Stop, worker};

#[cfg(not(target_os = "linux"))]
mod stub;

#[cfg(not(target_os = "linux"))]
pub use stub::{Action, Activation, Control, Error, Shortcuts, Stop, worker};
