use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager};

fn build(app: &AppHandle, on_lock: fn(&AppHandle)) -> tauri::Result<()> {
    let icon = tauri::image::Image::from_bytes(include_bytes!(
        "../../../../assets/brand/platform/linux/hicolor/32x32/apps/gg.scala.obsidian.png"
    ))?;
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
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "open" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "lock" => on_lock(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    Ok(())
}

pub fn install(app: &AppHandle, on_lock: fn(&AppHandle)) -> bool {
    if std::env::var_os("OBSIDIAN_NO_TRAY").is_some() {
        return false;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(app, on_lock)));
    std::panic::set_hook(previous);
    matches!(built, Ok(Ok(())))
}
