mod grant;
mod scope;
mod write;

use std::collections::BTreeMap;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{KEY_LEN, SubKey};
use obsidian_model::{ID_LEN, Item, ItemId, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{decode_canonical, encode};
use crate::{
    DirectoryEntry, FORMAT_VERSION, IdentityKeys, ItemKey, ItemRecord, KeyError, MembershipHead,
    MembershipLog, Permission, Pin, ShareGrant, VaultKey, VerifiedIdentity, WrappedItemKey,
};

pub use grant::{
    SERVICE_ACCOUNT_LABEL, SERVICE_TOKEN_ID_LEN, ServiceAccountGrant, ServiceAccountSpec,
    ServiceTokenId,
};
#[cfg(test)]
pub(crate) use grant::{WireServiceAccountGrant, WireVaultScope};
pub use scope::{MAX_SCOPE_VAULTS, ServiceRole, ServiceScope, VaultScope};
pub use write::{MAX_SERVICE_WRITE_LEN, SERVICE_WRITE_LABEL, ServiceWrite, ServiceWriteId};
#[cfg(test)]
pub(crate) use write::{WRITE_TITLE, WRITE_VERSION};

const MAX_SERVICE_PIN_LEN: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountKind {
    User,
    ServiceAccount,
}

impl AccountKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service-account",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::User, Self::ServiceAccount]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

pub struct ServiceAccount {
    keys: IdentityKeys,
    identity: VerifiedIdentity,
    grant: ServiceAccountGrant,
}

impl ServiceAccount {
    pub fn create(
        account: AccountId,
        spec: ServiceAccountSpec,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        now: u64,
    ) -> Result<(Self, DirectoryEntry), KeyError> {
        let keys = IdentityKeys::generate()?;
        let directory = DirectoryEntry::first(account, &keys);
        let (_, identity, _) = Pin::trust_on_first_use(&directory)?;
        let grant = ServiceAccountGrant::issue(&identity, spec, issuer)?;
        let service = Self::from_grant(keys, identity, grant, issuer.1, now)?;
        Ok((service, directory))
    }

    pub fn from_grant(
        keys: IdentityKeys,
        identity: VerifiedIdentity,
        grant: ServiceAccountGrant,
        issuer: &VerifiedIdentity,
        now: u64,
    ) -> Result<Self, KeyError> {
        if keys.public_at(identity.keys().suite()) != *identity.keys() {
            return Err(KeyError::WrongRecipient);
        }
        grant.verify(&identity, issuer, now)?;
        Ok(Self {
            keys,
            identity,
            grant,
        })
    }

    pub const fn kind(&self) -> AccountKind {
        AccountKind::ServiceAccount
    }

    pub fn account(&self) -> AccountId {
        self.identity.account()
    }

    pub fn identity(&self) -> &VerifiedIdentity {
        &self.identity
    }

    pub fn grant(&self) -> &ServiceAccountGrant {
        &self.grant
    }

    pub fn token_id(&self) -> ServiceTokenId {
        self.grant.token_id()
    }

    pub fn scope(&self) -> &ServiceScope {
        self.grant.scope()
    }

    pub fn check_valid_at(
        &self,
        issuer: &VerifiedIdentity,
        now: u64,
        pin: Option<&mut ServiceAccountPin>,
    ) -> Result<(), KeyError> {
        self.grant.verify(&self.identity, issuer, now)?;
        if let Some(pin) = pin {
            pin.check_grant(&self.grant, now)?;
        }
        Ok(())
    }

    pub fn refresh_grant(
        &mut self,
        next: ServiceAccountGrant,
        issuer: &VerifiedIdentity,
        now: u64,
        pin: &mut ServiceAccountPin,
    ) -> Result<(), KeyError> {
        next.verify(&self.identity, issuer, now)?;
        if next.epoch() < self.grant.epoch() {
            return Err(KeyError::EpochRollback);
        }
        pin.check_grant(&next, now)?;
        self.grant = next;
        Ok(())
    }

    pub fn require_write(&self, vault: VaultId, now: u64) -> Result<(), KeyError> {
        self.grant.check_time(now)?;
        self.grant.require_write(vault)
    }

    pub fn open_vault(
        &self,
        share_grant: &ShareGrant,
        sender: &VerifiedIdentity,
        log: &MembershipLog,
        head: &MembershipHead,
        now: u64,
    ) -> Result<ScopedVaultKey, KeyError> {
        self.open_vault_inner(share_grant, sender, log, head, now, None)
    }

    pub fn open_vault_pinned(
        &self,
        share_grant: &ShareGrant,
        sender: &VerifiedIdentity,
        log: &MembershipLog,
        head: &MembershipHead,
        now: u64,
        pin: &mut ServiceAccountPin,
    ) -> Result<ScopedVaultKey, KeyError> {
        self.open_vault_inner(share_grant, sender, log, head, now, Some(pin))
    }

    fn open_vault_inner(
        &self,
        share_grant: &ShareGrant,
        sender: &VerifiedIdentity,
        log: &MembershipLog,
        head: &MembershipHead,
        now: u64,
        pin: Option<&mut ServiceAccountPin>,
    ) -> Result<ScopedVaultKey, KeyError> {
        let mut next_pin = pin.as_deref().cloned();
        if let Some(next) = next_pin.as_mut() {
            next.check_grant(&self.grant, now)?;
        } else {
            self.grant.check_time(now)?;
        }
        if sender.account() == self.account() || sender.fingerprint() == self.identity.fingerprint()
        {
            return Err(KeyError::WrongSender);
        }
        let scoped_role = self
            .grant
            .scope()
            .role(share_grant.vault())
            .ok_or(KeyError::VaultOutOfScope)?;
        let grant_role = ServiceRole::try_from_role(share_grant.role())?;
        if grant_role.exceeds(scoped_role) {
            return Err(KeyError::ScopeExceeded);
        }
        if let Some(next) = next_pin.as_mut() {
            next.check_vault(share_grant.vault(), share_grant.epoch(), log, head)?;
        }
        let (key, opened_role) =
            share_grant.open_at((&self.keys, &self.identity), sender, log, head)?;
        let effective_role = ServiceRole::try_from_role(opened_role)?;
        if effective_role.exceeds(scoped_role) {
            return Err(KeyError::ScopeExceeded);
        }
        if let (Some(pin), Some(next)) = (pin, next_pin) {
            *pin = next;
        }
        Ok(ScopedVaultKey {
            key,
            role: effective_role,
        })
    }
}

pub struct ScopedVaultKey {
    key: VaultKey,
    role: ServiceRole,
}

impl ScopedVaultKey {
    pub fn vault(&self) -> VaultId {
        self.key.vault()
    }

    pub fn epoch(&self) -> u64 {
        self.key.epoch()
    }

    pub const fn role(&self) -> ServiceRole {
        self.role
    }

    pub const fn allows(&self, permission: Permission) -> bool {
        self.role.allows(permission)
    }

    pub fn require_write(&self) -> Result<(), KeyError> {
        self.role.require(Permission::WriteItems)
    }

    pub fn write_key(&self) -> Result<&VaultKey, KeyError> {
        self.require_write()?;
        Ok(&self.key)
    }

    pub fn manifest_key(&self) -> SubKey {
        self.key.manifest_key()
    }

    pub fn open_item_key(
        &self,
        wrapped: &WrappedItemKey,
        item: ItemId,
    ) -> Result<ItemKey, KeyError> {
        self.key.open_item_key(wrapped, item)
    }

    pub fn open_item(
        &self,
        wrapped: &WrappedItemKey,
        record: &ItemRecord,
        item: ItemId,
        version: u64,
    ) -> Result<Item, KeyError> {
        self.key
            .open_item_key(wrapped, item)?
            .open_item(record, self.key.vault(), item, version)
    }

    pub fn wrap_item_key(&self, item: ItemId, key: &ItemKey) -> Result<WrappedItemKey, KeyError> {
        self.require_write()?;
        self.key.wrap_item_key(item, key)
    }

    pub fn seal_item(
        &self,
        item_id: ItemId,
        version: u64,
        item: &Item,
    ) -> Result<(WrappedItemKey, ItemRecord), KeyError> {
        self.require_write()?;
        let item_key = ItemKey::generate()?;
        let record = item_key.seal_item(self.key.vault(), item_id, version, item)?;
        let wrapped = self.key.wrap_item_key(item_id, &item_key)?;
        Ok((wrapped, record))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountPin {
    account: AccountId,
    min_epoch: u64,
    last_seen_at: u64,
    vault_heads: BTreeMap<VaultId, (u64, MembershipHead)>,
}

impl ServiceAccountPin {
    pub fn new(grant: &ServiceAccountGrant, now: u64) -> Result<Self, KeyError> {
        grant.check_time(now)?;
        Ok(Self {
            account: grant.account(),
            min_epoch: grant.epoch(),
            last_seen_at: now,
            vault_heads: BTreeMap::new(),
        })
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn min_epoch(&self) -> u64 {
        self.min_epoch
    }

    pub fn last_seen_at(&self) -> u64 {
        self.last_seen_at
    }

    pub fn vault_head(&self, vault: VaultId) -> Option<(u64, MembershipHead)> {
        self.vault_heads.get(&vault).copied()
    }

    pub fn check_grant(&mut self, grant: &ServiceAccountGrant, now: u64) -> Result<(), KeyError> {
        if grant.account() != self.account {
            return Err(KeyError::AccountMismatch);
        }
        if now == 0 || now < self.last_seen_at {
            return Err(KeyError::ClockRollback);
        }
        grant.check_time(now)?;
        if grant.epoch() < self.min_epoch {
            return Err(KeyError::EpochRollback);
        }
        self.min_epoch = grant.epoch();
        self.last_seen_at = now;
        Ok(())
    }

    pub fn check_vault(
        &mut self,
        vault: VaultId,
        epoch: u64,
        log: &MembershipLog,
        head: &MembershipHead,
    ) -> Result<(), KeyError> {
        if log.vault() != vault || head.vault != vault {
            return Err(KeyError::WrongKey);
        }
        log.check_pin(head)?;
        if let Some((pinned_epoch, pinned_head)) = self.vault_heads.get(&vault) {
            log.check_pin(pinned_head)?;
            if head.seq < pinned_head.seq {
                return Err(KeyError::StaleMembership);
            }
            if epoch < *pinned_epoch {
                return Err(KeyError::EpochRollback);
            }
        } else if self.vault_heads.len() >= MAX_SCOPE_VAULTS {
            return Err(KeyError::TooLarge);
        }
        self.vault_heads.insert(vault, (epoch, *head));
        Ok(())
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireServicePin {
            v: FORMAT_VERSION,
            heads: self
                .vault_heads
                .iter()
                .map(|(&vault, &(epoch, head))| WireVaultHead {
                    seq: head.seq,
                    hash: ByteArray::new(head.hash),
                    epoch,
                    vault: ByteArray::new(vault.0),
                })
                .collect(),
            account: ByteArray::new(self.account.0),
            min_epoch: self.min_epoch,
            last_seen_at: self.last_seen_at,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireServicePin = decode_canonical(bytes, MAX_SERVICE_PIN_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        if wire.min_epoch == 0 || wire.last_seen_at == 0 {
            return Err(KeyError::Malformed);
        }
        if wire.heads.len() > MAX_SCOPE_VAULTS {
            return Err(KeyError::TooLarge);
        }
        let mut vault_heads = BTreeMap::new();
        let mut previous: Option<VaultId> = None;
        for entry in wire.heads {
            let vault = VaultId(entry.vault.into_array());
            if let Some(prev) = previous
                && vault <= prev
            {
                return Err(KeyError::InvalidScope);
            }
            previous = Some(vault);
            vault_heads.insert(
                vault,
                (
                    entry.epoch,
                    MembershipHead {
                        vault,
                        seq: entry.seq,
                        hash: entry.hash.into_array(),
                    },
                ),
            );
        }
        Ok(Self {
            account: AccountId(wire.account.into_array()),
            min_epoch: wire.min_epoch,
            last_seen_at: wire.last_seen_at,
            vault_heads,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireVaultHead {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
    epoch: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireServicePin {
    v: u64,
    heads: Vec<WireVaultHead>,
    account: ByteArray<ACCOUNT_ID_LEN>,
    min_epoch: u64,
    last_seen_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::TEST_SUITE;
    use crate::{MembershipChange, Role};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const VAULT_A: VaultId = VaultId([0x41; ID_LEN]);
    const VAULT_B: VaultId = VaultId([0x42; ID_LEN]);

    fn raised(byte: u8) -> (IdentityKeys, VerifiedIdentity) {
        let account = AccountId([byte; ACCOUNT_ID_LEN]);
        let old = IdentityKeys::generate().unwrap();
        let new = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &old)
            .rotate_at(&old, &new, TEST_SUITE)
            .unwrap();
        let entry = DirectoryEntry::from_cbor(&entry.to_cbor()).unwrap();
        let (_, identity, _) = Pin::trust_on_first_use(&entry).unwrap();
        (new, identity)
    }

    #[test]
    fn service_account_grants_bind_raised_directory_suites_and_canonical_scope_order() {
        let (issuer_keys, issuer_identity) = raised(1);
        let (service_keys, service_identity) = raised(2);
        let scope =
            ServiceScope::from_roles([(VAULT_B, Role::Edit), (VAULT_A, Role::View)]).unwrap();
        let ordered: Vec<_> = scope.vaults().map(VaultScope::vault).collect();
        assert_eq!(ordered, vec![VAULT_A, VAULT_B]);
        let spec =
            ServiceAccountSpec::new(ServiceTokenId::generate().unwrap(), 1, 1_000, 2_000, scope)
                .unwrap();
        let grant =
            ServiceAccountGrant::issue(&service_identity, spec, (&issuer_keys, &issuer_identity))
                .unwrap();
        let decoded = ServiceAccountGrant::from_cbor(&grant.to_cbor()).unwrap();
        assert_eq!(decoded, grant);
        let service = ServiceAccount::from_grant(
            service_keys,
            service_identity,
            decoded,
            &issuer_identity,
            1_500,
        )
        .unwrap();
        let (mut log, _) =
            MembershipLog::genesis(VAULT_A, 1, (&issuer_keys, &issuer_identity)).unwrap();
        log.issue(
            MembershipChange::Add {
                member: service.account(),
                role: Role::View,
            },
            (&issuer_keys, &issuer_identity),
        )
        .unwrap();
        let key = VaultKey::generate(VAULT_A, 1).unwrap();
        let share = service
            .grant()
            .seal_vault_grant(&key, service.identity(), (&issuer_keys, &issuer_identity))
            .unwrap();
        let opened = service
            .open_vault(&share, &issuer_identity, &log, &log.head(), 1_500)
            .unwrap();
        assert_eq!(opened.role(), ServiceRole::View);
    }

    #[test]
    fn unsorted_or_duplicate_scope_entries_in_grant_cbor_are_refused() {
        let (issuer_keys, issuer_identity) = raised(1);
        let (_, service_identity) = raised(2);
        let scope =
            ServiceScope::from_roles([(VAULT_A, Role::View), (VAULT_B, Role::Edit)]).unwrap();
        let grant = ServiceAccountGrant::issue(
            &service_identity,
            ServiceAccountSpec::new(ServiceTokenId([7; 16]), 1, 100, 200, scope).unwrap(),
            (&issuer_keys, &issuer_identity),
        )
        .unwrap();
        let encoded = grant.to_cbor();
        let pos_a = encoded
            .windows(ID_LEN)
            .position(|window| window == VAULT_A.0)
            .unwrap();
        let pos_b = encoded
            .windows(ID_LEN)
            .position(|window| window == VAULT_B.0)
            .unwrap();
        let mut swapped = encoded.clone();
        swapped[pos_a..pos_a + ID_LEN].copy_from_slice(&VAULT_B.0);
        swapped[pos_b..pos_b + ID_LEN].copy_from_slice(&VAULT_A.0);
        assert_eq!(
            ServiceAccountGrant::from_cbor(&swapped).err(),
            Some(KeyError::InvalidScope)
        );
        let mut duplicate = encoded;
        duplicate[pos_b..pos_b + ID_LEN].copy_from_slice(&VAULT_A.0);
        assert_eq!(
            ServiceAccountGrant::from_cbor(&duplicate).err(),
            Some(KeyError::InvalidScope)
        );
    }
}
