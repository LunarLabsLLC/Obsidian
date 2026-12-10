use tauri::AppHandle;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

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
