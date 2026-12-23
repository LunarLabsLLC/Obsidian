use obsidian_keys::{
    DirectoryEntry, IssuerHead, MembershipChange, MembershipEntry, MembershipLog, Pin,
    ScopedVaultKey, ServiceAccount, ServiceAccountGrant, ShareGrant, VerifiedIdentity,
};

use super::VaultStore;
use super::emergency::{open_items, verify_snapshot};
use super::sync::SyncRecord;
use crate::registry::{Hash, Registry};
use crate::{ItemId, Record, Vault, VaultError, VaultId};

pub struct ServiceReader {
    service: ServiceAccount,
    issuer: VerifiedIdentity,
    registry: Registry,
}

impl VaultStore {
    pub fn seal_service_vault(
        &self,
        grant: &ServiceAccountGrant,
        vault: VaultId,
        issuer: &VerifiedIdentity,
        service: &VerifiedIdentity,
        entries: &[MembershipEntry],
    ) -> Result<(Vec<MembershipEntry>, ShareGrant), VaultError> {
        let keys = self.identity_keys()?;
        let signer = (&keys, issuer);
        let key = &self.vaults.get(&vault).ok_or(VaultError::NotFound)?.key;
        let share = grant.seal_vault_grant(key, service, signer)?;
        let (seq, hash) = self.registry.head();
        let head = IssuerHead { seq, hash };
        let mut fresh = Vec::new();
        let mut log = if entries.is_empty() {
            let (log, genesis) = MembershipLog::genesis_at(vault, key.epoch(), signer, head)?;
            fresh.push(genesis);
            log
        } else {
            verified_log(&self.registry, vault, entries)?
        };
        if log.epoch() > key.epoch() {
            return Err(VaultError::Stale);
        }
        let (member, role) = (service.account(), share.role());
        let mut changes = Vec::new();
        let mut held = log.role(member);
        for epoch in log.epoch() + 1..=key.epoch() {
            if held.is_none() {
                changes.push(MembershipChange::Add { member, role });
            }
            changes.push(MembershipChange::Remove { member });
            changes.push(MembershipChange::Epoch { epoch });
            held = None;
        }
        match held {
            None => changes.push(MembershipChange::Add { member, role }),
            Some(held) if held != role => {
                changes.push(MembershipChange::ChangeRole { member, role });
            }
            Some(_) => {}
        }
        for change in changes {
            fresh.push(log.issue_at(change, signer, head)?);
        }
        log.check_grant(&share, &log.head())?;
        Ok((fresh, share))
    }

    pub fn service_reader(
        &self,
        grant: ServiceAccountGrant,
        issuer: VerifiedIdentity,
        registry: &[Vec<u8>],
        now: u64,
    ) -> Result<ServiceReader, VaultError> {
        let keys = self.identity_keys()?;
        let entry = DirectoryEntry::first(self.own_account(), &keys);
        let (_, identity, _) = Pin::trust_on_first_use(&entry)?;
        let service = ServiceAccount::from_grant(keys, identity, grant, &issuer, now)?;
        let registry = Registry::from_entries(registry.iter().map(Vec::as_slice))?;
        if registry.account().0 != issuer.account().0 {
            return Err(VaultError::Tampered);
        }
        Ok(ServiceReader {
            service,
            issuer,
            registry,
        })
    }
}

impl ServiceReader {
    pub fn open_key(
        &self,
        vault: VaultId,
        entries: &[MembershipEntry],
        share: &ShareGrant,
        now: u64,
    ) -> Result<ScopedVaultKey, VaultError> {
        let log = verified_log(&self.registry, vault, entries)?;
        let pinned = entries
            .iter()
            .filter_map(MembershipEntry::issuer_head)
            .filter_map(|head| self.registry.identity_at(head))
            .any(|identity| identity.fingerprint() == self.issuer.fingerprint());
        if !pinned || share.vault() != vault {
            return Err(VaultError::Tampered);
        }
        Ok(self
            .service
            .open_vault(share, &self.issuer, &log, &log.head(), now)?)
    }

    pub fn open_snapshot(
        &self,
        key: &ScopedVaultKey,
        receipt_head: (u64, Hash),
        commit: &[u8],
        records: Vec<SyncRecord>,
    ) -> Result<(Vault, Vec<(ItemId, Record)>), VaultError> {
        let source = (key.vault(), key.epoch());
        let head = verify_snapshot(&self.registry, source, receipt_head, commit, &records)?;
        let vault = head.open_meta_with(&key.manifest_key())?;
        let items = open_items(&head, records, |wrapped, item| {
            key.open_item_key(wrapped, item)
        })?;
        Ok((vault, items))
    }
}

fn verified_log(
    registry: &Registry,
    vault: VaultId,
    entries: &[MembershipEntry],
) -> Result<MembershipLog, VaultError> {
    let log = MembershipLog::verify_with_heads(entries, None, |account, head| {
        registry
            .identity_at(head)
            .filter(|identity| identity.account() == account)
    })
    .map_err(|_| VaultError::Tampered)?;
    if log.vault() == vault {
        Ok(log)
    } else {
        Err(VaultError::Tampered)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use obsidian_keys::{Role, ServiceAccountSpec, ServiceRole, ServiceScope, ServiceTokenId};

    use super::*;
    use crate::store::db;
    use crate::store::emergency::tests::{Party, owner, party, snapshot, verified};
    use crate::store::tests::FixedKey;

    const NOW: u64 = 1_800_000_000;

    fn grant(issuer: &VaultStore, service: &VaultStore, vault: VaultId) -> ServiceAccountGrant {
        let scope = ServiceScope::from_roles([(vault, Role::View)]).unwrap();
        ServiceAccountGrant::issue(
            &verified(service),
            ServiceAccountSpec::new(ServiceTokenId([7; 16]), 1, NOW, NOW + 60, scope).unwrap(),
            (&issuer.identity_keys().unwrap(), &verified(issuer)),
        )
        .unwrap()
    }

    fn seal(
        issuer: &VaultStore,
        service: &VaultStore,
        vault: VaultId,
        entries: &[MembershipEntry],
    ) -> (Vec<MembershipEntry>, ShareGrant) {
        let grant = grant(issuer, service, vault);
        issuer
            .seal_service_vault(
                &grant,
                vault,
                &verified(issuer),
                &verified(service),
                entries,
            )
            .unwrap()
    }

    fn reader(issuer: &VaultStore, service: &VaultStore, vault: VaultId) -> ServiceReader {
        let entries = db::registry(&issuer.connection).unwrap();
        service
            .service_reader(
                grant(issuer, service, vault),
                verified(issuer),
                &entries,
                NOW,
            )
            .unwrap()
    }

    #[test]
    fn a_service_account_opens_a_sealed_vault_and_refuses_an_incomplete_snapshot() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let (work, issuer) = (issuer.work, issuer.party.store);
        let (entries, share) = seal(&issuer, &service, work, &[]);
        assert_eq!(entries.len(), 2);
        assert!(seal(&issuer, &service, work, &entries).0.is_empty());

        let reader = reader(&issuer, &service, work);
        let opened = reader.open_key(work, &entries, &share, NOW).unwrap();
        assert_eq!(opened.role(), ServiceRole::View);
        let (head, commit, records) = snapshot(&issuer, work);
        let (vault, items) = reader
            .open_snapshot(&opened, head, &commit, records)
            .unwrap();
        assert_eq!(vault.name(), "Work");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].1.item().title(), "Bank");

        assert_eq!(
            reader
                .open_snapshot(&opened, head, &commit, Vec::new())
                .err(),
            Some(VaultError::Tampered)
        );
        let (_, commit, records) = snapshot(&issuer, issuer.personal_vault());
        assert_eq!(
            reader.open_snapshot(&opened, head, &commit, records).err(),
            Some(VaultError::Tampered)
        );
        assert!(reader.open_key(work, &entries, &share, NOW + 60).is_err());
    }

    #[test]
    fn a_service_account_refuses_a_registry_or_log_the_pinned_issuer_did_not_sign() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let Party { store: forger, .. } = party(&key);
        let (work, issuer) = (issuer.work, issuer.party.store);
        let (entries, share) = seal(&issuer, &service, work, &[]);
        let forged = db::registry(&forger.connection).unwrap();
        assert_eq!(
            service
                .service_reader(
                    grant(&issuer, &service, work),
                    verified(&issuer),
                    &forged,
                    NOW
                )
                .err(),
            Some(VaultError::Tampered)
        );

        let mut reader = reader(&issuer, &service, work);
        let forger_keys = forger.identity_keys().unwrap();
        let (seq, hash) = forger.registry.head();
        let (_, foreign) = MembershipLog::genesis_at(
            work,
            1,
            (&forger_keys, &verified(&forger)),
            IssuerHead { seq, hash },
        )
        .unwrap();
        let foreign = [foreign];
        assert_eq!(
            reader.open_key(work, &foreign, &share, NOW).err(),
            Some(VaultError::Tampered)
        );
        reader.registry = Registry::from_entries(forged.iter().map(Vec::as_slice)).unwrap();
        assert_eq!(
            reader.open_key(work, &foreign, &share, NOW).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            reader.open_key(work, &entries, &share, NOW).err(),
            Some(VaultError::Tampered)
        );
    }
}
