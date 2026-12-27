use obsidian_generator::{MASTER_PASSWORD_POLICY, PassphraseOptions, PasswordOptions};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, ipc::Channel};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::platform::{clipboard, files};
use crate::sync::deletion::AccountDeletionView;
use crate::sync::releases::{EmergencyRequest, RecoveryClaim};
use crate::sync::server::Synced;
use crate::transfer::import::Preview;
use crate::transfer::restore::{PickedBackup, RestoreReview, RestoreSummary};
use crate::vault::Session;
use crate::vault::account::{KitView, Status};
use crate::vault::items::{Code, Detail, ItemInput, SetupQr, Snapshot, Version};
use crate::vault::security::{BreachPlan, BreachProgress, BreachResult, CheckName, SecurityReport};
use crate::vault::share::{ShareCreated, ShareMetadata, ShareSettings, ShareSource};
#[cfg(unix)]
use crate::vault::ssh_agent;

fn file_dialog(app: &AppHandle) -> FileDialogBuilder<tauri::Wry> {
    let start = app.path().document_dir().or_else(|_| app.path().home_dir());
    match start {
        Ok(dir) => app.dialog().file().set_directory(dir),
        Err(_) => app.dialog().file(),
    }
}

async fn run<T: Send + 'static>(
    app: AppHandle,
    work: impl FnOnce(&AppHandle, &Session) -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    app.state::<Session>().touch();
    observe(app, work).await
}

async fn observe<T: Send + 'static>(
    app: AppHandle,
    work: impl FnOnce(&AppHandle, &Session) -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    tauri::async_runtime::spawn_blocking(move || work(&app, &app.state::<Session>()))
        .await
        .map_err(|error| AppError::Failed(error.to_string()))?
}

pub fn lock_now(app: &AppHandle) {
    app.state::<Session>().lock();
    let _ = app.emit("locked", ());
}

#[tauri::command]
pub async fn status(app: AppHandle) -> AppResult<Status> {
    observe(app, |_, session| Ok(session.status())).await
}

#[tauri::command]
pub async fn create_account(
    app: AppHandle,
    password: Zeroizing<String>,
    server: Option<String>,
    email: Option<String>,
) -> AppResult<KitView> {
    let filled = |value: Option<String>| value.filter(|value| !value.trim().is_empty());
    let (server, email) = (filled(server), filled(email));
    run(app, move |app, session| {
        let kit = session.create_account(&password, server.as_deref(), email.as_deref())?;
        resume_ssh_agent(app);
        Ok(kit)
    })
    .await
}

#[tauri::command]
pub async fn pending_kit(app: AppHandle) -> AppResult<Option<KitView>> {
    observe(app, |_, session| session.pending_kit()).await
}

#[tauri::command]
pub async fn confirm_kit(app: AppHandle, local: bool) -> AppResult<()> {
    run(app, move |_, session| session.confirm_kit(local)).await
}

#[tauri::command]
pub async fn discard_account(app: AppHandle) -> AppResult<()> {
    run(app, |_, session| session.discard_account()).await
}

#[tauri::command]
pub async fn connect_server(
    app: AppHandle,
    server: String,
    email: Option<String>,
    all_devices_updated: bool,
    password: Zeroizing<String>,
) -> AppResult<()> {
    let email = email.filter(|value| !value.trim().is_empty());
    run(app, move |_, session| {
        session.connect_server(&server, email.as_deref(), all_devices_updated, &password)
    })
    .await
}

#[tauri::command]
pub async fn sign_out(app: AppHandle) -> AppResult<()> {
    observe(app, |_, session| session.sign_out()).await
}

#[tauri::command]
pub async fn unsynced_changes(app: AppHandle) -> AppResult<Option<usize>> {
    observe(app, |_, session| session.unsynced_changes()).await
}

#[tauri::command]
pub async fn save_kit(app: AppHandle) -> AppResult<bool> {
    run(app, |app, session| {
        let text = session.kit_text()?;
        const NAME: &str = "obsidian-recovery-kit.txt";
        refuse_kit_id_name(recovery_kit_id(session).as_deref(), NAME)?;
        let Some(path) = file_dialog(app)
            .set_file_name(NAME)
            .blocking_save_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(false);
        };
        refuse_chosen_name(recovery_kit_id(session).as_deref(), &path)?;
        crate::platform::files::write_to_destination(&path, text.as_bytes())?;
        Ok(true)
    })
    .await
}

#[tauri::command]
pub async fn unlock(
    app: AppHandle,
    password: Zeroizing<String>,
    secret_key: Option<Zeroizing<String>>,
) -> AppResult<()> {
    run(app, move |app, session| {
        session.unlock(&password, secret_key.as_deref().map(String::as_str))?;
        resume_ssh_agent(app);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn lock(app: AppHandle) -> AppResult<()> {
    lock_now(&app);
    Ok(())
}

#[tauri::command]
pub async fn touch(app: AppHandle) -> AppResult<()> {
    app.state::<Session>().touch();
    Ok(())
}

#[tauri::command]
pub async fn snapshot(app: AppHandle) -> AppResult<Snapshot> {
    observe(app, |_, session| session.snapshot()).await
}

#[tauri::command]
pub async fn item_detail(app: AppHandle, handle: u32) -> AppResult<Detail> {
    observe(app, move |_, session| session.detail(handle)).await
}

#[tauri::command]
pub async fn security_report(app: AppHandle) -> AppResult<SecurityReport> {
    observe(app, |_, session| session.security_report()).await
}

#[tauri::command]
pub async fn share_create(
    app: AppHandle,
    source: ShareSource,
    settings: ShareSettings,
) -> AppResult<ShareCreated> {
    run(app, move |_, session| {
        session.share_create(source, settings)
    })
    .await
}

#[tauri::command]
pub async fn share_list(app: AppHandle) -> AppResult<Vec<ShareMetadata>> {
    run(app, |_, session| session.share_list()).await
}

#[tauri::command]
pub async fn share_revoke(app: AppHandle, id: String) -> AppResult<()> {
    run(app, move |_, session| session.share_revoke(&id)).await
}

#[tauri::command]
pub async fn breach_plan(app: AppHandle) -> AppResult<BreachPlan> {
    run(app, |_, session| session.breach_plan(None)).await
}

#[tauri::command]
pub async fn breach_check(
    app: AppHandle,
    source: String,
    generation: u64,
    progress: Channel<BreachProgress>,
) -> AppResult<BreachResult> {
    run(app, move |_, session| {
        session.breach_check(None, &source, generation, |counts| {
            let _ = progress.send(counts);
        })
    })
    .await
}

#[tauri::command]
pub async fn weekly_breach_check(app: AppHandle) -> AppResult<bool> {
    observe(app, |_, session| session.weekly_breach_check()).await
}

#[tauri::command]
pub async fn set_weekly_breach(
    app: AppHandle,
    source: String,
    generation: u64,
    enabled: bool,
) -> AppResult<BreachPlan> {
    run(app, move |_, session| {
        session.set_weekly_breach(&source, generation, enabled)
    })
    .await
}

#[tauri::command]
pub async fn set_breach_consent(
    app: AppHandle,
    source: Option<String>,
    generation: u64,
) -> AppResult<BreachPlan> {
    run(app, move |_, session| {
        session.set_breach_consent(source, generation)
    })
    .await
}

#[tauri::command]
pub async fn dismiss_finding(app: AppHandle, handle: u32, check: CheckName) -> AppResult<()> {
    run(app, move |_, session| {
        session.dismiss_finding(handle, check)
    })
    .await
}

#[tauri::command]
pub async fn show_finding(app: AppHandle, handle: u32, check: CheckName) -> AppResult<()> {
    run(app, move |_, session| session.show_finding(handle, check)).await
}

#[tauri::command]
pub async fn item_history(app: AppHandle, handle: u32) -> AppResult<Vec<Version>> {
    run(app, move |_, session| session.history(handle)).await
}

#[tauri::command]
pub async fn open_website(app: AppHandle, handle: u32, field: Option<String>) -> AppResult<()> {
    run(app, move |_, session| {
        let url = session.website_of(handle, field.as_deref())?;
        open::that_detached(url).map_err(AppError::from)
    })
    .await
}

#[tauri::command]
pub async fn reveal(app: AppHandle, handle: u32, field: String) -> AppResult<Zeroizing<String>> {
    run(app, move |_, session| session.reveal(handle, &field)).await
}

#[tauri::command]
pub async fn copy_field(app: AppHandle, handle: u32, field: String) -> AppResult<u32> {
    run(app, move |app, session| {
        let value = session.field_value(handle, &field)?;
        app.run_on_main_thread(move || clipboard::copy(value))
            .map_err(|error| AppError::Failed(error.to_string()))?;
        Ok(clipboard::CLEAR_AFTER_SECONDS)
    })
    .await
}

#[tauri::command]
pub async fn copy_text(app: AppHandle, text: Zeroizing<String>) -> AppResult<u32> {
    app.run_on_main_thread(move || clipboard::copy(text))
        .map_err(|error| AppError::Failed(error.to_string()))?;
    Ok(clipboard::CLEAR_AFTER_SECONDS)
}

#[tauri::command]
pub async fn totp(app: AppHandle, handle: u32) -> AppResult<Code> {
    observe(app, move |_, session| session.totp(handle)).await
}

#[tauri::command]
pub async fn otp_setup_qr(app: AppHandle, handle: u32) -> AppResult<SetupQr> {
    run(app, move |_, session| session.otp_setup_qr(handle)).await
}

#[tauri::command]
pub async fn save_item(app: AppHandle, item: ItemInput) -> AppResult<u32> {
    run(app, move |_, session| session.save_item(&item)).await
}

#[tauri::command]
pub async fn trash_items(app: AppHandle, handles: Vec<u32>) -> AppResult<()> {
    run(app, move |_, session| session.trash_items(&handles)).await
}

#[tauri::command]
pub async fn restore_item(app: AppHandle, handle: u32) -> AppResult<()> {
    run(app, move |_, session| session.restore_item(handle)).await
}

#[tauri::command]
pub async fn delete_forever(app: AppHandle, handle: u32) -> AppResult<()> {
    run(app, move |_, session| session.delete_forever(handle)).await
}

#[tauri::command]
pub async fn set_favourite(app: AppHandle, handle: u32, favourite: bool) -> AppResult<()> {
    run(app, move |_, session| {
        session.set_favourite(handle, favourite)
    })
    .await
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, name: String, icon: Option<String>) -> AppResult<String> {
    run(app, move |_, session| {
        session.create_vault(&name, icon.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn edit_vault(
    app: AppHandle,
    vault: String,
    name: Option<String>,
    icon: Option<String>,
) -> AppResult<()> {
    run(app, move |_, session| {
        session.edit_vault(&vault, name.as_deref(), icon.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn set_account_name(app: AppHandle, name: String) -> AppResult<()> {
    run(app, move |_, session| session.set_account_name(&name)).await
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum GeneratorOptions {
    #[serde(rename_all = "camelCase")]
    Password {
        length: usize,
        upper: bool,
        digits: bool,
        symbols: bool,
    },
    #[serde(rename_all = "camelCase")]
    Passphrase {
        words: usize,
        capitalise: bool,
        number: bool,
    },
}

#[derive(Serialize)]
pub struct Generated {
    value: Zeroizing<String>,
    score: u8,
}

pub fn meter(password: &str, inputs: &[&str]) -> u8 {
    obsidian_generator::score(password, inputs).max(1)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scored {
    title: String,
    fields: Vec<ScoredField>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoredField {
    name: String,
    value: String,
}

impl Scored {
    fn inputs(&self) -> Vec<&str> {
        obsidian_security::SCORED_FIELDS
            .into_iter()
            .filter_map(|name| {
                self.fields
                    .iter()
                    .find(|field| field.name == name)
                    .map(|field| field.value.as_str())
            })
            .chain([self.title.as_str()])
            .filter(|input| !input.is_empty())
            .collect()
    }
}

pub fn generate_value(options: &GeneratorOptions) -> AppResult<Generated> {
    let value = match options {
        GeneratorOptions::Password {
            length,
            upper,
            digits,
            symbols,
        } => obsidian_generator::password(&PasswordOptions {
            length: *length,
            lowercase: true,
            uppercase: *upper,
            digits: *digits,
            symbols: *symbols,
            exclude_ambiguous: false,
            exclude: String::new(),
            require_each_class: true,
        }),
        GeneratorOptions::Passphrase {
            words,
            capitalise,
            number,
        } => obsidian_generator::passphrase(&PassphraseOptions {
            words: *words,
            separator: "-".to_owned(),
            capitalize: *capitalise,
            include_digit: *number,
        }),
    }
    .map_err(|error| AppError::Invalid(error.to_string()))?;
    let score = meter(&value, &[]);
    Ok(Generated { value, score })
}

#[tauri::command]
pub async fn generate(options: GeneratorOptions) -> AppResult<Generated> {
    generate_value(&options)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strength {
    score: u8,
    too_short: bool,
    meets_policy: bool,
}

#[tauri::command]
pub async fn strength(password: Zeroizing<String>, item: Option<Scored>) -> AppResult<Strength> {
    let inputs = item.as_ref().map(Scored::inputs).unwrap_or_default();
    let checked = MASTER_PASSWORD_POLICY.check(&password, &inputs);
    Ok(Strength {
        score: meter(&password, &inputs),
        too_short: matches!(
            checked,
            Err(obsidian_generator::PolicyViolation::TooShort { .. })
        ),
        meets_policy: checked.is_ok(),
    })
}

#[tauri::command]
pub async fn sign_in(
    app: AppHandle,
    server: String,
    account: String,
    password: Zeroizing<String>,
    secret_key: Zeroizing<String>,
) -> AppResult<()> {
    run(app, move |app, session| {
        session.sign_in(&server, &account, &password, &secret_key)?;
        resume_ssh_agent(app);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn recovery_claims(app: AppHandle) -> AppResult<Vec<RecoveryClaim>> {
    observe(app, |_, session| session.recovery_claims()).await
}

#[tauri::command]
pub async fn cancel_recovery(app: AppHandle, id: String) -> AppResult<()> {
    run(app, move |_, session| session.cancel_recovery(&id)).await
}

#[tauri::command]
pub async fn emergency_requests(app: AppHandle) -> AppResult<Vec<EmergencyRequest>> {
    observe(app, |_, session| session.emergency_requests()).await
}

#[tauri::command]
pub async fn deny_emergency_request(app: AppHandle, grant: String) -> AppResult<()> {
    run(app, move |_, session| {
        session.deny_emergency_request(&grant)
    })
    .await
}

#[tauri::command]
pub async fn sync_now(app: AppHandle) -> AppResult<Option<Synced>> {
    observe(app, |_, session| session.sync_now()).await
}

#[tauri::command]
pub async fn account_deletion_status(app: AppHandle) -> AppResult<Option<AccountDeletionView>> {
    observe(app, |_, session| session.account_deletion_status()).await
}

#[tauri::command]
pub async fn schedule_account_deletion(
    app: AppHandle,
    password: Zeroizing<String>,
) -> AppResult<AccountDeletionView> {
    run(app, move |_, session| {
        session.schedule_account_deletion(&password)
    })
    .await
}

#[tauri::command]
pub async fn cancel_account_deletion(app: AppHandle) -> AppResult<AccountDeletionView> {
    run(app, |_, session| session.cancel_account_deletion()).await
}

#[tauri::command]
pub async fn import_pick(
    app: AppHandle,
    password: Option<Zeroizing<String>>,
) -> AppResult<Option<Preview>> {
    run(app, move |app, session| {
        if let Some(password) = password {
            return session.import_unlock(&password).map(Some);
        }
        let Some(path) = file_dialog(app)
            .add_filter("Export files", &["json", "csv", "zip", "obsidian"])
            .blocking_pick_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(None);
        };
        session.import_read(&path).map(Some)
    })
    .await
}

#[tauri::command]
pub async fn import_apply(app: AppHandle, vault: String) -> AppResult<usize> {
    run(app, move |_, session| session.import_apply(&vault)).await
}

#[tauri::command]
pub async fn restore_pick(app: AppHandle) -> AppResult<Option<PickedBackup>> {
    run(app, |app, session| {
        let picking = session.opening();
        session.check_local_restore()?;
        let Some(path) = file_dialog(app)
            .blocking_pick_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(None);
        };
        session.check_local_restore()?;
        session.restore_read(picking, &path).map(Some)
    })
    .await
}

#[tauri::command]
pub async fn restore_preview(
    app: AppHandle,
    ticket: String,
    recovery_key: Zeroizing<String>,
) -> AppResult<RestoreReview> {
    run(app, move |_, session| {
        session.restore_preview(&ticket, &recovery_key, false)
    })
    .await
}

#[tauri::command]
pub async fn restore_recount(app: AppHandle, ticket: String) -> AppResult<RestoreReview> {
    run(app, move |_, session| session.restore_recount(&ticket)).await
}

#[tauri::command]
pub async fn restore_cancel(app: AppHandle, ticket: String) -> AppResult<()> {
    run(app, move |_, session| session.restore_cancel(&ticket)).await
}

#[tauri::command]
pub async fn restore_apply(app: AppHandle, ticket: String) -> AppResult<RestoreSummary> {
    run(app, move |_, session| session.restore_apply(&ticket, false)).await
}

#[tauri::command]
pub async fn export_vault(app: AppHandle, password: Zeroizing<String>) -> AppResult<Option<usize>> {
    run(app, move |app, session| {
        if !session.is_unlocked() {
            return Err(AppError::Locked);
        }
        let Some(path) = file_dialog(app)
            .set_file_name("obsidian-export.json")
            .blocking_save_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(None);
        };
        session.export_to(&path, &password).map(Some)
    })
    .await
}

#[tauri::command]
pub async fn save_backup(app: AppHandle) -> AppResult<Option<String>> {
    run(app, |app, session| {
        let (backup, kit_id) = session.backup()?;
        let suggested = crate::transfer::backup::suggested_file_name();
        refuse_kit_id_name(kit_id.as_deref(), &suggested)?;
        let Some(path) = file_dialog(app)
            .set_file_name(&suggested)
            .blocking_save_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(None);
        };
        refuse_chosen_name(kit_id.as_deref(), &path)?;
        files::write_backup(&path, &backup).map_err(|_| AppError::FileNotWritten)?;
        Ok(path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()))
    })
    .await
}

fn refuse_kit_id_name(kit_id: Option<&str>, name: &str) -> AppResult<()> {
    if kit_id.is_some_and(|id| files::name_carries_recovery_kit_id(name, id)) {
        return Err(AppError::Invalid(
            "choose a file name that does not identify this account".to_owned(),
        ));
    }
    Ok(())
}

fn refuse_chosen_name(kit_id: Option<&str>, path: &std::path::Path) -> AppResult<()> {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Ok(());
    };
    refuse_kit_id_name(kit_id, name)
}

fn recovery_kit_id(session: &Session) -> Option<String> {
    session
        .with(|open| {
            Ok(open
                .store
                .recovery_target()
                .map(|(_, id)| data_encoding::HEXLOWER.encode(id.as_bytes())))
        })
        .ok()
        .flatten()
}

#[tauri::command]
pub async fn set_auto_lock(app: AppHandle, minutes: u32) -> AppResult<()> {
    run(app, move |_, session| session.set_auto_lock(minutes)).await
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn unlock_with_device(app: AppHandle) -> AppResult<()> {
    run(app, |app, session| {
        session.unlock_with_device()?;
        resume_ssh_agent(app);
        Ok(())
    })
    .await
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn enable_device_unlock(app: AppHandle, password: Zeroizing<String>) -> AppResult<()> {
    run(app, move |_, session| {
        session.enable_device_unlock(&password)
    })
    .await
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub async fn disable_device_unlock(app: AppHandle, password: Zeroizing<String>) -> AppResult<()> {
    run(app, move |_, session| {
        session.disable_device_unlock(&password)
    })
    .await
}

#[cfg(unix)]
fn resume_ssh_agent(app: &AppHandle) {
    let _ = ssh_agent::resume(
        app,
        ssh_agent::runtime_dir().as_deref(),
        ssh_agent::APPROVAL_TIMEOUT,
    );
}

#[cfg(not(unix))]
fn resume_ssh_agent(_: &AppHandle) {}

#[cfg(unix)]
#[tauri::command]
pub async fn ssh_agent_status(app: AppHandle) -> AppResult<ssh_agent::SshAgentStatus> {
    observe(app, |_, session| Ok(ssh_agent::status(session))).await
}

#[cfg(unix)]
#[tauri::command]
pub async fn set_ssh_agent(app: AppHandle, enabled: bool) -> AppResult<ssh_agent::SshAgentStatus> {
    run(app, move |app, _| {
        ssh_agent::set_enabled(
            app,
            enabled,
            ssh_agent::runtime_dir().as_deref(),
            ssh_agent::APPROVAL_TIMEOUT,
        )
    })
    .await
}

#[cfg(unix)]
#[tauri::command]
pub async fn ssh_agent_approve(
    app: AppHandle,
    request_id: String,
    password: Zeroizing<String>,
    secret_key: Option<Zeroizing<String>>,
) -> AppResult<()> {
    run(app, move |_, session| {
        ssh_agent::approve(
            session,
            &request_id,
            &password,
            secret_key.as_deref().map(String::as_str),
        )
    })
    .await
}

#[cfg(unix)]
#[tauri::command]
pub async fn ssh_agent_deny(app: AppHandle, request_id: String) -> AppResult<()> {
    run(app, move |_, session| ssh_agent::deny(session, &request_id)).await
}

#[cfg(test)]
mod tests {
    use obsidian_model::{Field, FieldKind, Item, ItemKind};

    use super::{GeneratorOptions, Scored, ScoredField};

    #[test]
    fn a_locked_vault_still_refuses_an_identifying_backup_name() {
        use crate::error::AppError;
        use crate::vault::testing::{PASSWORD, Scratch};
        use std::path::Path;

        let scratch = Scratch::new("backup-name-after-lock");
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();
        let (_, kit_id) = scratch.session.backup().unwrap();
        let name = format!("backup-{}.obsidian", kit_id.as_deref().unwrap());
        scratch.session.lock();
        assert!(matches!(
            super::refuse_chosen_name(kit_id.as_deref(), Path::new(&name)),
            Err(AppError::Invalid(_))
        ));
        assert!(
            super::refuse_chosen_name(kit_id.as_deref(), Path::new("vault-backup.obsidian"))
                .is_ok()
        );
    }

    #[test]
    fn the_form_scores_a_password_against_the_same_inputs_as_the_report() {
        let mut item = Item::new(ItemKind::Login, "Example Works SSO").unwrap();
        item.push(Field::text("username", FieldKind::Text, "mara.lindqvist").unwrap())
            .unwrap();
        item.push(Field::text("password", FieldKind::Hidden, "mara.lindqvist1").unwrap())
            .unwrap();
        let typed = Scored {
            title: "Example Works SSO".to_owned(),
            fields: vec![
                ScoredField {
                    name: "username".to_owned(),
                    value: "mara.lindqvist".to_owned(),
                },
                ScoredField {
                    name: "password".to_owned(),
                    value: "mara.lindqvist1".to_owned(),
                },
            ],
        };
        assert_eq!(typed.inputs(), obsidian_security::user_inputs(&item));
        assert!(
            super::meter("mara.lindqvist1", &typed.inputs()) < super::meter("mara.lindqvist1", &[])
        );
    }

    #[test]
    fn generated_values_follow_the_chosen_options() {
        let generated = super::generate_value(&GeneratorOptions::Password {
            length: 24,
            upper: false,
            digits: true,
            symbols: false,
        })
        .unwrap();
        assert_eq!(generated.value.len(), 24);
        assert!(
            generated
                .value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
        assert!(generated.score >= 3);
        let phrase = super::generate_value(&GeneratorOptions::Passphrase {
            words: 5,
            capitalise: false,
            number: false,
        })
        .unwrap();
        assert!(phrase.value.split('-').count() >= 5);
    }
}
