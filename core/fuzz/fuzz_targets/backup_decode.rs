#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::BackupFile;

fuzz_target!(|data: &[u8]| {
    if let Ok(backup) = BackupFile::from_bytes(data) {
        assert_eq!(backup.to_bytes(), data);
    }
});
