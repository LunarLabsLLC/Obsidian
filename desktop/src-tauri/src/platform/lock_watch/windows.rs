#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::OnceLock;

use ::windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use ::windows::Win32::System::LibraryLoader::GetModuleHandleW;
use ::windows::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
};
use ::windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use ::windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_CALLBACK, DefWindowProcW, DispatchMessageW, GetMessageW,
    HWND_MESSAGE, MSG, PBT_APMSUSPEND, RegisterClassW, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
};
use ::windows::core::{Result, w};
use tauri::AppHandle;

use super::Registration;

type LockTarget = (AppHandle, fn(&AppHandle));

static TARGET: OnceLock<LockTarget> = OnceLock::new();

fn fire() {
    if let Some((app, on_lock)) = TARGET.get() {
        on_lock(app);
    }
}

unsafe extern "system" fn on_message(
    window: HWND,
    message: u32,
    first: WPARAM,
    second: LPARAM,
) -> LRESULT {
    if message == WM_WTSSESSION_CHANGE && first.0 as u32 == WTS_SESSION_LOCK {
        fire();
    }
    unsafe { DefWindowProcW(window, message, first, second) }
}

unsafe extern "system" fn on_power(
    _context: *const c_void,
    event: u32,
    _setting: *const c_void,
) -> u32 {
    if event == PBT_APMSUSPEND {
        fire();
    }
    0
}

fn watch_session() -> Result<()> {
    let instance = unsafe { GetModuleHandleW(None) }?;
    let name = w!("ObsidianLockWatch");
    let class = WNDCLASSW {
        lpfnWndProc: Some(on_message),
        hInstance: instance.into(),
        lpszClassName: name,
        ..Default::default()
    };
    if unsafe { RegisterClassW(&class) } == 0 {
        return Err(::windows::core::Error::from_thread());
    }
    let window = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            name,
            name,
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(instance.into()),
            None,
        )
    }?;
    unsafe { WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) }?;
    super::current().session_lock = Registration::Registered;
    let mut message = MSG::default();
    let result = loop {
        match unsafe { GetMessageW(&mut message, None, 0, 0) }.0 {
            -1 => break Err(::windows::core::Error::from_thread()),
            0 => break Ok(()),
            _ => {
                unsafe { DispatchMessageW(&message) };
            }
        }
    };
    result.and(unsafe { WTSUnRegisterSessionNotification(window) })
}

fn watch_power() -> Result<()> {
    let parameters = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(on_power),
        Context: std::ptr::null_mut(),
    }));
    let mut registration: *mut c_void = std::ptr::null_mut();
    unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            HANDLE(parameters as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS as *mut c_void),
            &raw mut registration,
        )
    }
    .ok()
}

pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    if TARGET.set((app.clone(), on_lock)).is_err() {
        return;
    }
    let session = std::thread::Builder::new().spawn(|| {
        let _ = watch_session();
        let mut watchers = super::current();
        watchers.session_lock = watchers.session_lock.ended();
    });
    if session.is_err() {
        super::current().session_lock = Registration::Unavailable;
    }
    super::current().suspend = Registration::of(&watch_power());
}
