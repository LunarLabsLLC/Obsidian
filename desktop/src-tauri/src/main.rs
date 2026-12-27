#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod error;
mod net;
mod platform;
mod sync;
mod transfer;
mod vault;

use std::time::Duration;

use tauri::Manager;

fn main() {
    #[cfg(target_os = "linux")]
    gtk::glib::set_prgname(Some("gg.scala.obsidian"));
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::create_account,
            commands::pending_kit,
            commands::confirm_kit,
            commands::discard_account,
            commands::connect_server,
            commands::sign_out,
            commands::unsynced_changes,
            commands::save_kit,
            commands::unlock,
            #[cfg(target_os = "linux")]
            commands::unlock_with_device,
            #[cfg(target_os = "linux")]
            commands::enable_device_unlock,
            #[cfg(target_os = "linux")]
            commands::disable_device_unlock,
            commands::lock,
            commands::touch,
            commands::snapshot,
            commands::item_detail,
            commands::item_history,
            commands::security_report,
            commands::share_create,
            commands::share_list,
            commands::share_revoke,
            commands::breach_plan,
            commands::breach_check,
            commands::weekly_breach_check,
            commands::set_weekly_breach,
            commands::set_breach_consent,
            commands::dismiss_finding,
            commands::show_finding,
            commands::open_website,
            commands::reveal,
            commands::copy_field,
            commands::copy_text,
            commands::totp,
            commands::otp_setup_qr,
            commands::save_item,
            commands::trash_items,
            commands::restore_item,
            commands::delete_forever,
            commands::set_favourite,
            commands::create_vault,
            commands::edit_vault,
            commands::set_account_name,
            commands::generate,
            commands::strength,
            commands::sign_in,
            commands::sync_now,
            commands::account_deletion_status,
            commands::schedule_account_deletion,
            commands::cancel_account_deletion,
            commands::recovery_claims,
            commands::cancel_recovery,
            commands::emergency_requests,
            commands::deny_emergency_request,
            commands::import_pick,
            commands::import_apply,
            commands::restore_pick,
            commands::restore_preview,
            commands::restore_recount,
            commands::restore_cancel,
            commands::restore_apply,
            commands::export_vault,
            commands::save_backup,
            commands::set_auto_lock,
            #[cfg(unix)]
            commands::ssh_agent_status,
            #[cfg(unix)]
            commands::set_ssh_agent,
            #[cfg(unix)]
            commands::ssh_agent_approve,
            #[cfg(unix)]
            commands::ssh_agent_deny,
            #[cfg(target_os = "linux")]
            platform::global_shortcuts::ipc::linux_global_shortcut_status,
            #[cfg(target_os = "linux")]
            platform::global_shortcuts::ipc::linux_global_shortcut_admit_settings,
            #[cfg(target_os = "linux")]
            platform::global_shortcuts::ipc::linux_global_shortcut_release_settings,
            #[cfg(target_os = "linux")]
            platform::global_shortcuts::ipc::linux_global_shortcut_setup_open_obsidian,
            #[cfg(target_os = "linux")]
            platform::global_shortcuts::ipc::linux_global_shortcut_resume_session,
        ])
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            platform::files::private_dir(&dir)?;
            let keeping = if obsidian_keystore::wanted() {
                vault::Keeping::Platform
            } else {
                vault::Keeping::None
            };
            app.manage(vault::Session::new(dir, keeping));
            let handle = app.handle().clone();
            platform::tray::install(&handle, commands::lock_now);
            platform::global_shortcuts::GlobalShortcuts::start(&handle);
            platform::lock_watch::start(&handle, commands::lock_now);
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    if handle.state::<vault::Session>().idle_expired() {
                        commands::lock_now(&handle);
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("obsidian desktop")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                platform::global_shortcuts::GlobalShortcuts::shutdown(app);
                app.state::<vault::Session>().lock();
            }
        });
}
