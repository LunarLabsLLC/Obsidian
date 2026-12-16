use tauri::{AppHandle, State, Webview};

use crate::error::{AppError, AppResult};

use super::linux::{
    GlobalShortcuts, OpenObsidianStatus, ShortcutBindingError, trusted_webview_label,
};

fn require_main(webview: &Webview) -> AppResult<()> {
    if trusted_webview_label(webview.label()) {
        Ok(())
    } else {
        Err(AppError::Refused)
    }
}

fn require_settings_flow(shortcuts: &GlobalShortcuts) -> AppResult<()> {
    if shortcuts.settings_flow_active() {
        Ok(())
    } else {
        Err(AppError::Refused)
    }
}

fn map_bind_error(error: ShortcutBindingError) -> AppError {
    AppError::Failed(error.code().into())
}

#[tauri::command]
pub fn linux_global_shortcut_status(
    webview: Webview,
    app: AppHandle,
    shortcuts: State<'_, GlobalShortcuts>,
) -> AppResult<OpenObsidianStatus> {
    require_main(&webview)?;
    Ok(shortcuts.status(&app))
}

#[tauri::command]
pub fn linux_global_shortcut_admit_settings(
    webview: Webview,
    shortcuts: State<'_, GlobalShortcuts>,
) -> AppResult<()> {
    require_main(&webview)?;
    shortcuts.admit_settings();
    Ok(())
}

#[tauri::command]
pub fn linux_global_shortcut_release_settings(
    webview: Webview,
    shortcuts: State<'_, GlobalShortcuts>,
) -> AppResult<()> {
    require_main(&webview)?;
    shortcuts.release_settings();
    Ok(())
}

#[tauri::command]
pub async fn linux_global_shortcut_setup_open_obsidian(
    webview: Webview,
    app: AppHandle,
    shortcuts: State<'_, GlobalShortcuts>,
) -> AppResult<()> {
    require_main(&webview)?;
    require_settings_flow(&shortcuts)?;
    shortcuts
        .bind_open_obsidian(&app)
        .await
        .map_err(map_bind_error)
}

#[tauri::command]
pub async fn linux_global_shortcut_resume_session(
    webview: Webview,
    app: AppHandle,
    shortcuts: State<'_, GlobalShortcuts>,
) -> AppResult<()> {
    require_main(&webview)?;
    require_settings_flow(&shortcuts)?;
    shortcuts
        .replace_portal_session_from_user_action(&app)
        .await
        .map_err(map_bind_error)
}
