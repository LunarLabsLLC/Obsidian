#[cfg(target_os = "linux")]
use std::{cell::Cell, time::Duration};

#[cfg(target_os = "linux")]
use tokio::sync::oneshot;

use tauri::{AppHandle, Manager};

#[cfg(target_os = "linux")]
const WAYLAND_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn raise_main(app: &AppHandle, activation_token: Option<&str>, activation_time: Option<u64>) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    #[cfg(not(target_os = "linux"))]
    let _ = (activation_token, activation_time);
    #[cfg(target_os = "linux")]
    if let Ok(gtk_window) = window.gtk_window() {
        use gdk::prelude::*;
        use gtk::prelude::*;
        let surface = gtk_window.window();
        let backend = surface.as_ref().map(|surface| surface.display().backend());
        match backend {
            Some(gdk::Backend::Wayland) => {
                if let Some(token) = activation_token.filter(|token| !token.is_empty()) {
                    let _ = window.unminimize();
                    let _ = window.show();
                    if let Some(surface) =
                        gtk_window.window().filter(|surface| surface.is_viewable())
                    {
                        surface.set_startup_id(token);
                    }
                    return;
                }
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
pub struct ParentWindow {
    identifier: String,
    _release: Option<oneshot::Sender<()>>,
}

#[cfg(target_os = "linux")]
impl AsRef<str> for ParentWindow {
    fn as_ref(&self) -> &str {
        &self.identifier
    }
}

#[cfg(target_os = "linux")]
pub async fn parent_window(app: &AppHandle) -> Result<ParentWindow, ParentWindowError> {
    let main = app.clone();
    let (send, receive) = oneshot::channel();
    let (release, released) = oneshot::channel();
    app.run_on_main_thread(move || {
        if send.is_closed() {
            return;
        }
        let outcome = match resolve_parent_window(&main) {
            Ok(ParentSurface::X11(parent)) => ParentWait::Ready(Ok(parent)),
            Ok(ParentSurface::Wayland(gdk_window)) => {
                ParentWait::Wayland(begin_wayland_export(gdk_window, released))
            }
            Err(error) => ParentWait::Ready(Err(error)),
        };
        let _ = send.send(outcome);
    })
    .map_err(|_| ParentWindowError::MissingWindow)?;
    let (identifier, release) = match receive
        .await
        .map_err(|_| ParentWindowError::MissingWindow)?
    {
        ParentWait::Ready(parent) => (parent?, None),
        ParentWait::Wayland(wait) => {
            let identifier = tokio::time::timeout(WAYLAND_EXPORT_TIMEOUT, wait)
                .await
                .map_err(|_| ParentWindowError::WaylandExportFailed)?
                .map_err(|_| ParentWindowError::WaylandExportFailed)??;
            (identifier, Some(release))
        }
    };
    Ok(ParentWindow {
        identifier,
        _release: release,
    })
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
    Wayland(oneshot::Receiver<Result<String, ParentWindowError>>),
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
#[allow(unsafe_code)]
fn begin_wayland_export(
    gdk_window: gdk::Window,
    released: oneshot::Receiver<()>,
) -> oneshot::Receiver<Result<String, ParentWindowError>> {
    use std::ffi::{CStr, c_char, c_void};

    use gdkwayland::ffi;
    use glib::{object::Cast, translate::ToGlibPtr};

    type ExportOutlet = Cell<Option<oneshot::Sender<Result<String, ParentWindowError>>>>;

    unsafe extern "C" fn export_ready(
        _: *mut ffi::GdkWaylandWindow,
        handle: *const c_char,
        data: *mut c_void,
    ) {
        let outlet = unsafe { &*data.cast::<ExportOutlet>() };
        if let Some(send) = outlet.take() {
            let result = if handle.is_null() {
                Err(ParentWindowError::WaylandExportFailed)
            } else {
                unsafe { CStr::from_ptr(handle) }
                    .to_str()
                    .ok()
                    .filter(|handle| !handle.is_empty())
                    .map(|handle| format!("wayland:{handle}"))
                    .ok_or(ParentWindowError::WaylandExportFailed)
            };
            let _ = send.send(result);
        }
    }

    unsafe extern "C" fn destroy_outlet(data: *mut c_void) {
        drop(unsafe { Box::from_raw(data.cast::<ExportOutlet>()) });
    }

    let (send, receive) = oneshot::channel();
    let Ok(wayland) = gdk_window.downcast::<gdkwayland::WaylandWindow>() else {
        let _ = send.send(Err(ParentWindowError::UnsupportedDisplay));
        return receive;
    };
    let outlet = Box::into_raw(Box::new(ExportOutlet::new(Some(send))));
    let started = unsafe {
        ffi::gdk_wayland_window_export_handle(
            wayland.to_glib_none().0,
            Some(export_ready),
            outlet.cast(),
            Some(destroy_outlet),
        )
    };
    if started == 0 {
        let outlet = unsafe { Box::from_raw(outlet) };
        if let Some(send) = outlet.take() {
            let _ = send.send(Err(ParentWindowError::WaylandExportFailed));
        }
        return receive;
    }

    drop(glib::MainContext::default().spawn_local(async move {
        let _ = released.await;
        wayland.unexport_handle();
    }));
    receive
}
