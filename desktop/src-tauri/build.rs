const COMMANDS: &[&str] = &[
    "status",
    "create_account",
    "confirm_kit",
    "save_kit",
    "unlock",
    "lock",
    "touch",
    "snapshot",
    "item_detail",
    "reveal",
    "copy_field",
    "copy_text",
    "totp",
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
    "set_auto_lock",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
