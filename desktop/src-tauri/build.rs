const COMMANDS: &[&str] = &[
    "status",
    "create_account",
    "pending_kit",
    "confirm_kit",
    "discard_account",
    "connect_server",
    "sign_out",
    "unsynced_changes",
    "save_kit",
    "unlock",
    "lock",
    "touch",
    "snapshot",
    "item_detail",
    "item_history",
    "open_website",
    "reveal",
    "copy_field",
    "copy_text",
    "totp",
    "otp_setup_qr",
    "save_item",
    "trash_items",
    "restore_item",
    "delete_forever",
    "set_favourite",
    "create_vault",
    "generate",
    "strength",
    "sign_in",
    "sync_now",
    "import_pick",
    "import_apply",
    "export_vault",
    "share_create",
    "share_list",
    "share_revoke",
    "set_auto_lock",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
