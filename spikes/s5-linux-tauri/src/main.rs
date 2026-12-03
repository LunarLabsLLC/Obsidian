mod clipboard;
mod secret;
mod vault;

use std::env;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

pub fn log(event: &str, detail: impl std::fmt::Display) {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    println!("SPIKE {ms} {event} {detail}");
}

fn env_ms(name: &str) -> Option<u64> {
    env::var(name).ok().and_then(|v| v.parse().ok())
}

fn after(app: &AppHandle, ms: u64, f: impl FnOnce(&AppHandle) + Send + 'static) {
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        let inner = app.clone();
        let _ = app.run_on_main_thread(move || f(&inner));
    });
}

#[derive(Default)]
struct Session {
    store: Mutex<Option<obsidian_vault::VaultStore>>,
    first_password: Mutex<Option<Zeroizing<String>>>,
}

#[derive(Serialize)]
struct Unlocked {
    count: usize,
    titles: Vec<String>,
    ms: u128,
}

#[tauri::command]
fn ready() {
    log("ready", "unlock screen interactive");
}

#[tauri::command]
async fn unlock(
    app: AppHandle,
    session: State<'_, Session>,
    password: String,
) -> Result<Unlocked, String> {
    let password = Zeroizing::new(password);
    log("unlock-request", format!("len={}", password.len()));
    let path = vault_path();
    let started = Instant::now();
    let opened = tauri::async_runtime::spawn_blocking(move || vault::unlock(&path, &password))
        .await
        .map_err(|e| e.to_string())?;
    let (store, summary) = opened.inspect_err(|e| log("unlock-failed", e))?;
    let ms = started.elapsed().as_millis();
    log("unlock-ok", format!("items={} ms={ms}", summary.count));
    *session.first_password.lock().unwrap() = summary.first_password;
    *session.store.lock().unwrap() = Some(store);
    if let Some(delay) = env_ms("SPIKE_COPY_AFTER_UNLOCK_MS") {
        after(&app, delay, |app| copy_first(app.clone(), app.state()));
    }
    Ok(Unlocked {
        count: summary.count,
        titles: summary.titles,
        ms,
    })
}

#[tauri::command]
fn copy_first(app: AppHandle, session: State<'_, Session>) {
    let Some(secret) = session.first_password.lock().unwrap().clone() else {
        log("copy-skipped", "locked");
        return;
    };
    let _ = app.run_on_main_thread(move || clipboard::copy(secret, clear_secs()));
}

fn lock(app: &AppHandle) {
    let session = app.state::<Session>();
    session.store.lock().unwrap().take();
    session.first_password.lock().unwrap().take();
    log("locked", "store dropped");
}

fn clear_secs() -> u32 {
    env::var("SPIKE_CLEAR_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
}

fn vault_path() -> PathBuf {
    env::var_os("SPIKE_VAULT")
        .map(PathBuf::from)
        .expect("SPIKE_VAULT")
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?;
    let menu = Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", "Open Obsidian", true, None::<&str>)?,
            &MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?,
        ],
    )?;
    TrayIconBuilder::with_id("obsidian")
        .icon(icon)
        .menu(&menu)
        .on_menu_event(|app, event| {
            log("tray-menu-event", event.id().as_ref());
            match event.id().as_ref() {
                "lock" => lock(app),
                "quit" => app.exit(0),
                _ => {}
            }
        })
        .build(app)?;
    log("tray-built", "id=obsidian");
    Ok(())
}

fn report_display() {
    let display = gtk::gdk::Display::default().map(|d| {
        use gtk::glib::prelude::ObjectExt;
        d.type_().name().to_string()
    });
    log(
        "display",
        format!(
            "gdk={display:?} WAYLAND_DISPLAY={:?} DISPLAY={:?}",
            env::var("WAYLAND_DISPLAY").ok(),
            env::var("DISPLAY").ok(),
        ),
    );
    let webkit = std::fs::read_to_string("/proc/self/maps")
        .ok()
        .and_then(|maps| {
            maps.lines()
                .filter_map(|l| l.split_whitespace().nth(5))
                .find(|p| p.contains("libwebkit2gtk"))
                .map(str::to_owned)
        });
    log("webkit-loaded", format!("{webkit:?}"));
}

fn main() {
    log("main", std::process::id());
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["seed", path, count] => return vault::seed_cli(path, count.parse().expect("count")),
        ["secret", rest @ ..] => return secret::cli(rest),
        _ => {}
    }
    tauri::Builder::default()
        .manage(Session::default())
        .invoke_handler(tauri::generate_handler![ready, unlock, copy_first])
        .setup(|app| {
            let handle = app.handle();
            report_display();
            if env::var("SPIKE_NO_TRAY").is_err() {
                setup_tray(handle)?;
            }
            if let Some(ms) = env_ms("SPIKE_EXIT_AT_MS") {
                after(handle, ms, |app| app.exit(0));
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("tauri run");
}
