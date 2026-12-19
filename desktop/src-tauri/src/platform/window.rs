use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::{AppHandle, Manager};

const WAYLAND_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn raise_main(app: &AppHandle, activation_token: Option<&str>, activation_time: Option<u64>) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    #[cfg(target_os = "linux")]
    if let Ok(gtk_window) = window.gtk_window() {
        use gdk::prelude::*;
        use gtk::prelude::*;
        let surface = gtk_window.window();
        let backend = surface.as_ref().map(|surface| surface.display().backend());
        match backend {
            Some(gdk::Backend::Wayland) => {
                if let Some(timestamp) = activation_time {
                    gtk_window.present_with_time(timestamp as u32);
                } else {
                    gtk_window.present();
                }
            }
            _ => {
                if activation_token.is_none()
                    && let Some(timestamp) =
                        activation_time.and_then(|time| u32::try_from(time).ok())
                    && timestamp != 0
                    && let Some(x11_window) = surface
                        .as_ref()
                        .and_then(|surface| surface.downcast_ref::<gdkx11::X11Window>())
                    && std::env::var_os("XDG_SESSION_TYPE").is_some_and(|session| session == "x11")
                    && std::env::var("XDG_CURRENT_DESKTOP")
                        .is_ok_and(|desktop| desktop.split(':').any(|name| name == "KDE"))
                {
                    x11_window.set_user_time(timestamp);
                    gtk_window.deiconify();
                    gtk_window.show_all();
                    gtk_window.present_with_time(timestamp);
                    return;
                }
                if let Some(token) = activation_token {
                    gtk_window.set_startup_id(token);
                }
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return;
            }
        }
    }
    let _ = window.unminimize();
    let _ = window.show();
}

#[cfg(target_os = "linux")]
pub async fn parent_window(app: &AppHandle) -> Result<String, ParentWindowError> {
    let main = app.clone();
    let (send, receive) = tokio::sync::oneshot::channel();
    app.clone()
        .run_on_main_thread(move || {
            let outcome = match resolve_parent_window(&main) {
                Ok(ParentSurface::X11(parent)) => ParentWait::Ready(Ok(parent)),
                Ok(ParentSurface::Wayland(gdk_window)) => {
                    ParentWait::Wayland(begin_wayland_export(gdk_window))
                }
                Err(error) => ParentWait::Ready(Err(error)),
            };
            let _ = send.send(outcome);
        })
        .map_err(|_| ParentWindowError::MissingWindow)?;
    match receive
        .await
        .map_err(|_| ParentWindowError::MissingWindow)?
    {
        ParentWait::Ready(parent) => parent,
        ParentWait::Wayland(wait) => tokio::time::timeout(WAYLAND_EXPORT_TIMEOUT, wait)
            .await
            .map_err(|_| ParentWindowError::WaylandExportFailed)?
            .map_err(|_| ParentWindowError::WaylandExportFailed)?,
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum ParentWindowError {
    MissingWindow,
    UnsupportedDisplay,
    WaylandExportFailed,
}

#[cfg(target_os = "linux")]
enum ParentWait {
    Ready(Result<String, ParentWindowError>),
    Wayland(tokio::sync::oneshot::Receiver<Result<String, ParentWindowError>>),
}

#[cfg(target_os = "linux")]
enum ParentSurface {
    X11(String),
    Wayland(gdk::Window),
}

#[cfg(target_os = "linux")]
fn resolve_parent_window(app: &AppHandle) -> Result<ParentSurface, ParentWindowError> {
    use gdk::prelude::*;
    use gtk::prelude::*;
    let window = app
        .get_webview_window("main")
        .ok_or(ParentWindowError::MissingWindow)?;
    let gtk_window = window
        .gtk_window()
        .map_err(|_| ParentWindowError::MissingWindow)?;
    let gdk_window = gtk_window
        .window()
        .ok_or(ParentWindowError::MissingWindow)?;
    if gdk_window.display().backend() == gdk::Backend::Wayland {
        Ok(ParentSurface::Wayland(gdk_window))
    } else {
        Ok(ParentSurface::X11(x11_parent(&gdk_window)?))
    }
}

#[cfg(target_os = "linux")]
fn x11_parent(gdk_window: &gdk::Window) -> Result<String, ParentWindowError> {
    use glib::object::Cast;
    gdk_window
        .downcast_ref::<gdkx11::X11Window>()
        .map(|window| format!("x11:0x{:x}", window.xid()))
        .ok_or(ParentWindowError::UnsupportedDisplay)
}

#[cfg(target_os = "linux")]
type ParentSender = tokio::sync::oneshot::Sender<Result<String, ParentWindowError>>;

#[cfg(target_os = "linux")]
fn begin_wayland_export(
    gdk_window: gdk::Window,
) -> tokio::sync::oneshot::Receiver<Result<String, ParentWindowError>> {
    use glib::object::Cast;

    let (send, receive) = tokio::sync::oneshot::channel();
    let outlet = Arc::new(Mutex::new(Some(send)));
    let Some(wayland) = gdk_window.downcast_ref::<gdkwayland::WaylandWindow>() else {
        finish_export(&outlet, Err(ParentWindowError::UnsupportedDisplay));
        return receive;
    };
    let wayland = wayland.clone();
    let finished = Arc::new(AtomicBool::new(false));
    let started = wayland.export_handle({
        let outlet = Arc::clone(&outlet);
        let finished = Arc::clone(&finished);
        move |window, handle| {
            finished.store(true, Ordering::SeqCst);
            window.unexport_handle();
            finish_export(&outlet, Ok(format!("wayland:{handle}")));
        }
    });
    if !started {
        finish_export(&outlet, Err(ParentWindowError::WaylandExportFailed));
        return receive;
    }
    let timeout_window = wayland.clone();
    let timeout_outlet = Arc::clone(&outlet);
    let timeout_finished = Arc::clone(&finished);
    glib::timeout_add_local(WAYLAND_EXPORT_TIMEOUT, move || {
        if !timeout_finished.swap(true, Ordering::SeqCst) {
            timeout_window.unexport_handle();
            finish_export(&timeout_outlet, Err(ParentWindowError::WaylandExportFailed));
        }
        glib::ControlFlow::Break
    });
    receive
}

#[cfg(target_os = "linux")]
fn finish_export(
    outlet: &Arc<Mutex<Option<ParentSender>>>,
    result: Result<String, ParentWindowError>,
) {
    let Some(sender) = outlet.lock().ok().and_then(|mut guard| guard.take()) else {
        return;
    };
    let _ = sender.send(result);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn export_outlet_delivers_once() {
        let (send, receive) = tokio::sync::oneshot::channel();
        let outlet = Arc::new(Mutex::new(Some(send)));
        finish_export(&outlet, Ok("wayland:fixture".into()));
        finish_export(&outlet, Err(ParentWindowError::WaylandExportFailed));
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(receive)
            .unwrap()
            .unwrap();
        assert_eq!(result, "wayland:fixture");
    }
}
