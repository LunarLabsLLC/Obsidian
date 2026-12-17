use obsidian_vault::BackupProtection;

use crate::error::AppResult;
use crate::vault::Session;

impl Session {
    pub fn backup(&self) -> AppResult<Vec<u8>> {
        self.with(|open| {
            open.store.require_confirmed_recovery_key()?;
            Ok(open
                .store
                .create_backup(BackupProtection::RecoveryKey, None)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use obsidian_crypto::RecoveryKey;

    use crate::vault::items::tests::add_login;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[test]
    fn a_backup_waits_for_the_confirmed_kit_and_opens_with_its_recovery_key() {
        let scratch = Scratch::new("backup");
        let kit = scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        add_login(&scratch.session, "Example Travel");
        assert!(scratch.session.backup().is_err());
        scratch.session.confirm_kit(false).unwrap();
        let bytes = scratch.session.backup().unwrap();
        let recovery_key = RecoveryKey::parse(&kit.recovery_key).unwrap();
        let (contents, _) = obsidian_vault::open_backup(&bytes, &recovery_key).unwrap();
        assert_eq!(contents.vaults().len(), 1);
    }
}
