use obsidian_crypto::{NONCE_LEN, Nonce, Purpose, TAG_LEN, decrypt, encrypt};
use serde_bytes::ByteArray;

use super::{Change, VaultStore, db};
use crate::cbor::{decode_canonical, encode, encode_secret};
use crate::{ID_LEN, ItemId, MAX_VAULT_ITEMS, MAX_VAULTS, VaultError, VaultId};

const SLOT: &str = "extension-recent";
const MAX_USAGE_BYTES: usize = MAX_VAULTS * MAX_VAULT_ITEMS * 44 + 5;
type Entry = (ByteArray<ID_LEN>, ByteArray<ID_LEN>, u64);

impl VaultStore {
    pub fn extension_recent(&self) -> Vec<(VaultId, ItemId)> {
        self.extension_usage()
            .into_iter()
            .map(|(vault, item, _)| (VaultId(vault.into_array()), ItemId(item.into_array())))
            .filter(|&(vault, item)| self.extension_item_exists(vault, item))
            .collect()
    }

    pub fn record_extension_use(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        if !self.extension_item_exists(vault, item) {
            return Ok(());
        }
        let mut usage = self.extension_usage();
        usage.retain(|&(entry_vault, entry_item, _)| {
            let pair = (
                VaultId(entry_vault.into_array()),
                ItemId(entry_item.into_array()),
            );
            pair != (vault, item) && self.extension_item_exists(pair.0, pair.1)
        });
        usage.insert(
            0,
            (
                ByteArray::new(vault.0),
                ByteArray::new(item.0),
                self.unix_now_ms()?,
            ),
        );
        let plaintext = encode_secret(&usage, 0);
        let nonce = Nonce::generate()?;
        let key = self.user_key.derive(Purpose::VaultManifest);
        let ciphertext = encrypt(&key, &nonce, &self.extension_usage_aad(), &plaintext)?;
        let mut data = nonce.as_bytes().to_vec();
        data.extend(ciphertext);
        self.apply(vec![Change::Slot(SLOT, data)])
    }

    fn extension_item_exists(&self, vault: VaultId, item: ItemId) -> bool {
        self.item(vault, item)
            .is_ok_and(|record| record.trashed().is_none())
    }

    fn extension_usage(&self) -> Vec<Entry> {
        self.open_extension_usage().unwrap_or_default()
    }

    fn open_extension_usage(&self) -> Option<Vec<Entry>> {
        let data = db::slot(&self.connection, SLOT).ok()??;
        if data.len() > MAX_USAGE_BYTES + NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ciphertext) = data.split_first_chunk::<NONCE_LEN>()?;
        let key = self.user_key.derive(Purpose::VaultManifest);
        let plaintext = decrypt(
            &key,
            &Nonce::from_bytes(*nonce),
            &self.extension_usage_aad(),
            ciphertext,
        )
        .ok()?;
        decode_canonical(plaintext.as_bytes(), MAX_USAGE_BYTES).ok()
    }

    fn extension_usage_aad(&self) -> Vec<u8> {
        encode(&("obsidian/v1/extension-recent", ByteArray::new(self.store.0)))
    }
}
