use std::collections::{BTreeMap, BTreeSet};

use obsidian_crypto::{KEY_LEN, NONCE_LEN, Nonce, Purpose, TAG_LEN, decrypt, encrypt};
use obsidian_security::{BreachCheck, Check, password};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use super::{ACCOUNT_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode, encode_secret};
use crate::{BreachFinding, BreachRequest, ID_LEN, ItemId, VaultError, VaultId};

const CONSENT_SLOT: &str = "breach-consent";
const SCHEDULE_SLOT: &str = "breach-schedule";
const SLOT: &str = "breach-cache";
const BUCKET: usize = 4096;
const ENCODED_RESULT_CAPACITY: usize = 74;
const MAX_CACHE_LEN: usize =
    crate::MAX_VAULTS * crate::model::MAX_VAULT_ITEMS * ENCODED_RESULT_CAPACITY + BUCKET;

type Identity = (ByteArray<ID_LEN>, ByteArray<ID_LEN>, ByteArray<KEY_LEN>);
pub(super) type Results = BTreeMap<Identity, bool>;

pub struct BreachScan {
    source: String,
    approval: [u8; NONCE_LEN],
    identities: BTreeSet<Identity>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum BreachConsent {
    #[default]
    Pending,
    On(String),
    Paused,
    Off,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
pub struct BreachSchedule {
    pub source: String,
    pub next_due: Option<u64>,
    pub last_finished: Option<u64>,
    pub incomplete: bool,
    pub revision: u64,
}

impl VaultStore {
    pub fn breach_consent(&self) -> Result<BreachConsent, VaultError> {
        self.read_breach_setting(&self.connection, CONSENT_SLOT)
    }

    pub fn breach_approval(&self, source: &str) -> Result<Option<[u8; NONCE_LEN]>, VaultError> {
        Ok(self
            .approved_breach_source(&self.connection)?
            .filter(|(approved, _)| approved == source)
            .map(|(_, approval)| approval))
    }

    fn approved_breach_source(
        &self,
        connection: &Connection,
    ) -> Result<Option<(String, [u8; NONCE_LEN])>, VaultError> {
        let Some((BreachConsent::On(source), approval)) =
            self.read_breach_setting_with_nonce(connection, CONSENT_SLOT)?
        else {
            return Ok(None);
        };
        Ok(Some((source, approval)))
    }

    pub fn breach_schedule(&self) -> Result<BreachSchedule, VaultError> {
        self.read_breach_setting(&self.connection, SCHEDULE_SLOT)
    }

    fn read_breach_setting<T: Default + serde::de::DeserializeOwned + serde::Serialize>(
        &self,
        connection: &Connection,
        slot: &str,
    ) -> Result<T, VaultError> {
        Ok(self
            .read_breach_setting_with_nonce(connection, slot)?
            .map(|(setting, _)| setting)
            .unwrap_or_default())
    }

    fn read_breach_setting_with_nonce<T: serde::de::DeserializeOwned + serde::Serialize>(
        &self,
        connection: &Connection,
        slot: &str,
    ) -> Result<Option<(T, [u8; NONCE_LEN])>, VaultError> {
        if db::slot(connection, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let Some(bytes) = db::slot(connection, slot)? else {
            return Ok(None);
        };
        let Ok(plain) = self.open_security_slot(slot, &bytes, BUCKET) else {
            return Ok(None);
        };
        let (nonce, _) = bytes.split_first_chunk().ok_or(VaultError::Damaged)?;
        let setting = decode_canonical(obsidian_keys::unpad(plain.as_bytes())?, BUCKET)?;
        Ok(Some((setting, *nonce)))
    }

    pub fn set_breach_consent(&self, consent: &BreachConsent) -> Result<(), VaultError> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if self.read_breach_setting::<BreachConsent>(&tx, CONSENT_SLOT)? == *consent {
            return Ok(());
        }
        let previous: BreachSchedule = self.read_breach_setting(&tx, SCHEDULE_SLOT)?;
        let schedule = BreachSchedule {
            revision: previous.revision.wrapping_add(1),
            ..BreachSchedule::default()
        };
        self.write_security_slot(
            &tx,
            SCHEDULE_SLOT,
            &encode_secret(&schedule, BUCKET),
            BUCKET,
        )?;
        db::delete_slot(&tx, SLOT)?;
        let plain = encode_secret(consent, BUCKET);
        self.write_security_slot(&tx, CONSENT_SLOT, &plain, BUCKET)?;
        tx.commit()?;
        Ok(())
    }

    pub fn update_breach_schedule(
        &self,
        source: &str,
        expected_approval: Option<[u8; NONCE_LEN]>,
        update: impl FnOnce(&mut BreachSchedule) -> bool,
    ) -> Result<Option<BreachSchedule>, VaultError> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if !matches!(self.approved_breach_source(&tx)?,
            Some((approved, approval)) if approved == source
                && expected_approval.is_none_or(|expected| expected == approval))
        {
            return Ok(None);
        }
        let mut schedule = self.read_breach_setting(&tx, SCHEDULE_SLOT)?;
        if !update(&mut schedule) {
            return Ok(None);
        }
        self.write_security_slot(
            &tx,
            SCHEDULE_SLOT,
            &encode_secret(&schedule, BUCKET),
            BUCKET,
        )?;
        tx.commit()?;
        Ok(Some(schedule))
    }

    pub fn security_breach_scan(
        &self,
        source: &str,
    ) -> Result<(Vec<BreachRequest>, BreachScan), VaultError> {
        let approval = self.breach_approval(source)?.ok_or(VaultError::Stale)?;
        let check = self.breach_cache_check(Some(&approval))?;
        let requests = check
            .prefixes()
            .map(|prefix| BreachRequest::for_prefix(source, prefix))
            .collect();
        let identities = check
            .prefixes()
            .flat_map(|prefix| check.keys_for_prefix(prefix).copied())
            .collect();
        Ok((
            requests,
            BreachScan {
                source: source.to_owned(),
                approval,
                identities,
            },
        ))
    }

    fn breach_cache_check(
        &self,
        approval: Option<&[u8; NONCE_LEN]>,
    ) -> Result<BreachCheck<Identity>, VaultError> {
        let key = self.user_key.derive(Purpose::BreachCacheIdentity);
        let items = self.checked_items()?;
        let entries = items
            .into_iter()
            .filter_map(|((vault, item), record)| {
                let password = password(record.item())?;
                let mut message =
                    Zeroizing::new(Vec::with_capacity(NONCE_LEN + 3 * ID_LEN + password.len()));
                if let Some(approval) = approval {
                    message.extend_from_slice(approval);
                }
                message.extend_from_slice(&self.store.0);
                message.extend_from_slice(&vault.0);
                message.extend_from_slice(&item.0);
                message.extend_from_slice(password.as_bytes());
                Some(key.mac(&message).map(|tag| {
                    (
                        (
                            ByteArray::new(vault.0),
                            ByteArray::new(item.0),
                            ByteArray::new(tag),
                        ),
                        record.item(),
                    )
                }))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(BreachCheck::new(entries))
    }

    pub fn security_breach_cache(&self) -> Result<(Vec<(VaultId, ItemId)>, usize), VaultError> {
        let approval = self
            .approved_breach_source(&self.connection)?
            .map(|(_, approval)| approval);
        let check = self.breach_cache_check(approval.as_ref())?;
        let mut results = if approval.is_some() {
            self.read_breach_cache(&self.connection)?
        } else {
            Results::new()
        };
        if approval.is_some() && self.is_read_only() {
            results.extend(
                self.read_only_breach_results
                    .iter()
                    .map(|(id, hit)| (*id, *hit)),
            );
        }
        let mut findings = Vec::new();
        let mut unchecked = 0;
        for prefix in check.prefixes() {
            let mut covered = true;
            for identity in check.keys_for_prefix(prefix) {
                match results.get(identity) {
                    Some(true) => findings.push(item_ids(identity)),
                    Some(false) => {}
                    None => covered = false,
                }
            }
            unchecked += usize::from(!covered);
        }
        Ok((findings, unchecked))
    }

    pub fn cache_breach_answers(
        &mut self,
        scan: BreachScan,
        answers: &[(String, Vec<u8>)],
        weekly_revision: Option<u64>,
        still_live: impl FnOnce() -> bool,
    ) -> Result<(usize, Vec<BreachFinding>), VaultError> {
        if answers.is_empty() {
            return Ok((0, Vec::new()));
        }
        let current = self.breach_cache_check(Some(&scan.approval))?;
        let mut updates = Results::new();
        let mut answered = 0;
        let mut findings = Vec::new();
        for (prefix, body) in answers {
            let Ok(matches) = current.answer(prefix, body) else {
                continue;
            };
            answered += 1;
            let mut positive = BTreeSet::new();
            for found in matches {
                if scan.identities.contains(&found.key) {
                    let (vault, item) = item_ids(&found.key);
                    findings.push(BreachFinding {
                        vault,
                        item,
                        count: found.count,
                        dismissed: self.finding_dismissed(vault, item, Check::Breached)?,
                    });
                    positive.insert(found.key);
                }
            }
            for identity in current
                .keys_for_prefix(prefix)
                .filter(|id| scan.identities.contains(id))
            {
                updates.insert(*identity, positive.contains(identity));
            }
        }
        if !updates.is_empty() {
            self.merge_breach_cache(scan, &current, updates, weekly_revision, still_live)?;
        }
        Ok((answered, findings))
    }

    fn merge_breach_cache(
        &mut self,
        scan: BreachScan,
        current: &BreachCheck<Identity>,
        updates: Results,
        weekly_revision: Option<u64>,
        still_live: impl FnOnce() -> bool,
    ) -> Result<(), VaultError> {
        let approved = |store: &Self, connection: &Connection| {
            if !matches!(store.approved_breach_source(connection)?,
                Some((source, approval)) if source == scan.source && approval == scan.approval)
            {
                return Ok(false);
            }
            if let Some(revision) = weekly_revision {
                let schedule: BreachSchedule =
                    store.read_breach_setting(connection, SCHEDULE_SLOT)?;
                return Ok(schedule.source == scan.source
                    && schedule.next_due.is_some()
                    && schedule.revision == revision);
            }
            Ok::<_, VaultError>(true)
        };
        if self.is_read_only() {
            if !approved(self, &self.connection)? || !still_live() {
                return Err(VaultError::Stale);
            }
            self.read_only_breach_results.extend(updates);
            return Ok(());
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if !approved(self, &tx)? {
            return Err(VaultError::Stale);
        }
        let mut results = self.read_breach_cache(&tx)?;
        let live: BTreeSet<_> = current
            .prefixes()
            .flat_map(|prefix| current.keys_for_prefix(prefix))
            .collect();
        results.retain(|identity, _| live.contains(identity));
        results.extend(updates);
        self.write_breach_cache(&tx, results)?;
        if !still_live() {
            return Err(VaultError::Stale);
        }
        tx.commit()?;
        Ok(())
    }

    fn read_breach_cache(&self, connection: &Connection) -> Result<Results, VaultError> {
        let Some(bytes) = db::slot(connection, SLOT)? else {
            return Ok(Results::new());
        };
        Ok(self.open_breach_cache(&bytes).unwrap_or_default())
    }

    fn open_breach_cache(&self, bytes: &[u8]) -> Result<Results, VaultError> {
        let plaintext = self.open_security_slot(SLOT, bytes, MAX_CACHE_LEN)?;
        decode_canonical(obsidian_keys::unpad(plaintext.as_bytes())?, MAX_CACHE_LEN)
    }

    fn open_security_slot(
        &self,
        slot: &str,
        bytes: &[u8],
        max_len: usize,
    ) -> Result<obsidian_crypto::Plaintext, VaultError> {
        if bytes.len() > max_len + NONCE_LEN + TAG_LEN {
            return Err(VaultError::TooLarge);
        }
        let (nonce, sealed) = bytes
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(VaultError::Damaged)?;
        let key = self.user_key.derive(Purpose::VaultManifest);
        Ok(decrypt(
            &key,
            &Nonce::from_bytes(*nonce),
            &self.security_slot_aad(slot),
            sealed,
        )?)
    }

    fn write_breach_cache(
        &self,
        connection: &Connection,
        results: Results,
    ) -> Result<(), VaultError> {
        let plain = encode_secret(&results, results.len() * ENCODED_RESULT_CAPACITY + BUCKET);
        self.write_security_slot(connection, SLOT, &plain, MAX_CACHE_LEN)
    }

    fn write_security_slot(
        &self,
        connection: &Connection,
        slot: &str,
        plain: &[u8],
        max_len: usize,
    ) -> Result<(), VaultError> {
        let padded = obsidian_keys::pad(plain, BUCKET);
        if padded.len() > max_len {
            return Err(VaultError::TooLarge);
        }
        let key = self.user_key.derive(Purpose::VaultManifest);
        let nonce = Nonce::generate()?;
        let mut bytes = nonce.as_bytes().to_vec();
        bytes.extend(encrypt(
            &key,
            &nonce,
            &self.security_slot_aad(slot),
            &padded,
        )?);
        db::put_slot(connection, slot, &bytes)
    }

    fn security_slot_aad(&self, slot: &str) -> Vec<u8> {
        let domain = format!("obsidian/v1/{slot}");
        let store = ByteArray::new(self.store.0);
        if matches!(slot, CONSENT_SLOT | SCHEDULE_SLOT) {
            return encode(&(domain, store, ByteArray::new(self.device_id().0)));
        }
        encode(&(domain, store))
    }
}

fn item_ids(identity: &Identity) -> (VaultId, ItemId) {
    (
        VaultId(identity.0.into_array()),
        ItemId(identity.1.into_array()),
    )
}
