use obsidian_passkey::{Assertion, NewCredential, Passkey, PasskeyError, Registration, SignIn};

use crate::store::VaultStore;
use crate::{ItemId, VaultError, VaultId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyEntry {
    pub vault: VaultId,
    pub item: ItemId,
    pub rp_id: String,
    pub username: Option<String>,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
}

impl VaultStore {
    pub fn passkeys(&self) -> Result<Vec<PasskeyEntry>, VaultError> {
        self.select_passkeys(|_| true)
    }

    pub fn passkeys_for(
        &self,
        rp_id: &str,
        allow: &[Vec<u8>],
    ) -> Result<Vec<PasskeyEntry>, VaultError> {
        self.select_passkeys(|passkey| passkey.answers(rp_id, allow))
    }

    pub fn register_passkey(
        &mut self,
        vault: VaultId,
        request: &Registration<'_>,
    ) -> Result<(ItemId, NewCredential), VaultError> {
        let held = self.passkeys_for(request.rp_id, &[])?;
        let (item, credential) = obsidian_passkey::register(request, |id| {
            held.iter().any(|entry| entry.credential_id == id)
        })?;
        Ok((self.add_item(vault, item)?, credential))
    }

    pub fn sign_in_with_passkey(
        &self,
        vault: VaultId,
        item: ItemId,
        request: &SignIn<'_>,
    ) -> Result<Assertion, VaultError> {
        let record = self.item(vault, item)?;
        if record.trashed().is_some() {
            return Err(VaultError::Trashed);
        }
        let passkey = Passkey::read(record.item()).ok_or(PasskeyError::NotAllowed)?;
        Ok(passkey.sign_in(request, self.is_backed_up(vault, item))?)
    }

    fn select_passkeys(
        &self,
        wanted: impl Fn(&Passkey<'_>) -> bool,
    ) -> Result<Vec<PasskeyEntry>, VaultError> {
        let mut entries = Vec::new();
        for (vault, _) in self.vaults() {
            for (item, record) in self.items(vault)? {
                if let Some(passkey) = Passkey::read(record.item()).filter(&wanted) {
                    entries.push(PasskeyEntry {
                        vault,
                        item,
                        rp_id: passkey.rp_id().to_owned(),
                        username: passkey.username().map(str::to_owned),
                        credential_id: passkey.credential_id().to_vec(),
                        user_handle: passkey.user_handle().to_vec(),
                    });
                }
            }
        }
        Ok(entries)
    }
}
