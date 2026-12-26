use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, Fingerprint, IssuerHead, MembershipChange, MembershipEntry, MembershipLog, Pin,
    ScopedVaultKey, ServiceAccount, ServiceAccountGrant, ServiceWrite, ShareGrant,
    VerifiedIdentity,
};
use obsidian_model::Field;

use super::Change;
use super::VaultStore;
use super::emergency::{open_items, verify_snapshot};
use super::service_pin::{ServicePin, pin_refusal};
use super::sync::SyncRecord;
use crate::registry::{Hash, Registry};
use crate::{ItemId, Record, Vault, VaultError, VaultId};

pub struct ServiceReader {
    service: ServiceAccount,
    pinned: Fingerprint,
    issuer: VerifiedIdentity,
    registry: Registry,
    pin: ServicePin,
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

    pub fn issued_service_grant(&self, grant: &ServiceAccountGrant) -> bool {
        self.registry
            .published_identities()
            .any(|issuer| grant.verify_issuer(&issuer).is_ok())
    }

    pub fn receive_service_write(
        &mut self,
        grant: &ServiceAccountGrant,
        service: &VerifiedIdentity,
        write: &ServiceWrite,
    ) -> Result<bool, VaultError> {
        match self.checked_service_write(grant, service, write) {
            Ok(Some(record)) => {
                let change = Change::Item(write.vault(), write.item(), Box::new(record));
                self.apply(vec![change])?;
                Ok(true)
            }
            Ok(None) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn checked_service_write(
        &self,
        grant: &ServiceAccountGrant,
        service: &VerifiedIdentity,
        write: &ServiceWrite,
    ) -> Result<Option<Record>, VaultError> {
        let issuer = self
            .registry
            .published_identities()
            .last()
            .ok_or(VaultError::Tampered)?;
        let vault = self.vaults.get(&write.vault());
        let field = write.open(
            &vault.ok_or(VaultError::NotFound)?.key,
            grant,
            service,
            &issuer,
        )?;
        let now = self.unix_now();
        let created = write.created().min(now);
        let mut record = self.live_item(write.vault(), write.item())?.duplicate()?;
        let changed = record.receive_service_write(write.id().0, &field, created, now)?;
        Ok(changed.then_some(record))
    }

    pub fn remove_service_member(
        &self,
        member: AccountId,
        vault: VaultId,
        issuer: &VerifiedIdentity,
        entries: &[MembershipEntry],
    ) -> Result<Vec<MembershipEntry>, VaultError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let mut log = verified_log(&self.registry, vault, entries)?;
        if log.role(member).is_none() {
            return Ok(Vec::new());
        }
        let epoch = log.epoch() + 1;
        if epoch > self.registry.epoch() {
            return Err(VaultError::RotationRequired);
        }
        let keys = self.identity_keys()?;
        let (seq, hash) = self.registry.head();
        [
            MembershipChange::Remove { member },
            MembershipChange::Epoch { epoch },
        ]
        .into_iter()
        .map(|change| Ok(log.issue_at(change, (&keys, issuer), IssuerHead { seq, hash })?))
        .collect()
    }

    pub fn service_reader(
        &self,
        grant: ServiceAccountGrant,
        pinned: &VerifiedIdentity,
        registry: &[Vec<u8>],
        now: u64,
        pin: Option<ServicePin>,
    ) -> Result<ServiceReader, VaultError> {
        let keys = self.identity_keys()?;
        let entry = DirectoryEntry::first(self.own_account(), &keys);
        let (_, identity, _) = Pin::trust_on_first_use(&entry)?;
        let registry = Registry::from_entries(registry.iter().map(Vec::as_slice))?;
        if registry.account().0 != pinned.account().0 {
            return Err(VaultError::Tampered);
        }
        let pinned = pinned.fingerprint();
        let issuer = registry
            .successor(pinned, grant.issuer_fingerprint())
            .ok_or(VaultError::Tampered)?;
        let service = ServiceAccount::from_grant(keys, identity, grant, &issuer, now)?;
        let pin = match pin {
            Some(pin) if !pin.belongs_to(service.grant()) => return Err(VaultError::Tampered),
            Some(mut pin) => {
                pin.receive_registry(&registry)?;
                pin
            }
            None => ServicePin::new(service.grant(), &registry, now)?,
        };
        Ok(ServiceReader {
            service,
            pinned,
            issuer,
            registry,
            pin,
        })
    }
}

impl ServiceReader {
    pub fn pin(&self) -> &ServicePin {
        &self.pin
    }

    pub fn seal_write(
        &self,
        key: &ScopedVaultKey,
        item: ItemId,
        field: Field,
        now: u64,
    ) -> Result<ServiceWrite, VaultError> {
        Ok(self.service.seal_write(key, item, field, now)?)
    }

    pub fn open_key(
        &mut self,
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
            .any(|identity| identity.fingerprint() == self.pinned);
        if !pinned || share.vault() != vault {
            return Err(VaultError::Tampered);
        }
        self.service
            .open_vault_pinned(
                share,
                &self.issuer,
                &log,
                &log.head(),
                now,
                &mut self.pin.grants,
            )
            .map_err(pin_refusal)
    }

    pub fn open_snapshot(
        &mut self,
        key: &ScopedVaultKey,
        receipt_head: (u64, Hash),
        commit: &[u8],
        records: Vec<SyncRecord>,
    ) -> Result<(Vault, Vec<(ItemId, Record)>), VaultError> {
        let source = (key.vault(), key.epoch());
        let head = verify_snapshot(&self.registry, source, receipt_head, commit, &records)?;
        self.pin.check_commit(&head)?;
        let vault = head.open_meta_with(&key.manifest_key())?;
        let items = open_items(&head, records, |wrapped, item| {
            key.open_item_key(wrapped, item)
        })?;
        self.pin.accept_commit(&head);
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
    use crate::store::{Rotation, RotationRecovery};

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
                &verified(issuer),
                &entries,
                NOW,
                None,
            )
            .unwrap()
    }

    fn rotate(store: &mut VaultStore, key: &FixedKey) {
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: Some(key),
                password: None,
            })
            .unwrap();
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

        let mut reader = reader(&issuer, &service, work);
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
    fn a_removed_service_account_cannot_open_what_was_written_after_the_key_rotation() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let (work, mut issuer) = (issuer.work, issuer.party.store);
        let member = verified(&service).account();
        let (mut entries, share) = seal(&issuer, &service, work, &[]);
        let grant = grant(&issuer, &service, work);
        let remove = |issuer: &VaultStore, entries: &[MembershipEntry]| {
            issuer.remove_service_member(member, work, &verified(issuer), entries)
        };
        assert_eq!(remove(&issuer, &[]), Ok(Vec::new()));
        assert_eq!(remove(&issuer, &entries), Err(VaultError::RotationRequired));

        let mut before = reader(&issuer, &service, work);
        let held = before.open_key(work, &entries, &share, NOW).unwrap();
        rotate(&mut issuer, &key);
        let removed = remove(&issuer, &entries).unwrap();
        assert_eq!(
            removed
                .iter()
                .map(MembershipEntry::change)
                .collect::<Vec<_>>(),
            [
                MembershipChange::Remove { member },
                MembershipChange::Epoch { epoch: 1 },
            ]
        );
        entries.extend(removed);
        assert_eq!(remove(&issuer, &entries), Ok(Vec::new()));
        assert!(issuer.issued_service_grant(&grant));
        assert!(!service.issued_service_grant(&grant));

        let registry = db::registry(&issuer.connection).unwrap();
        let mut after = ServiceReader {
            registry: Registry::from_entries(registry.iter().map(Vec::as_slice)).unwrap(),
            ..before
        };
        assert_eq!(
            after.open_key(work, &entries, &share, NOW).err(),
            Some(VaultError::Tampered)
        );
        let (head, commit, records) = snapshot(&issuer, work);
        assert!(after.open_snapshot(&held, head, &commit, records).is_err());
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
                    &verified(&issuer),
                    &forged,
                    NOW,
                    None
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

    fn pinned_reader(
        issuer: &VaultStore,
        service: &VaultStore,
        grant: &ServiceAccountGrant,
        now: u64,
        pin: &ServicePin,
    ) -> Result<ServiceReader, VaultError> {
        let entries = db::registry(&issuer.connection).unwrap();
        let pin = ServicePin::from_cbor(&pin.to_cbor()).unwrap();
        service.service_reader(grant.clone(), &verified(issuer), &entries, now, Some(pin))
    }

    fn grant_at(
        issuer: &VaultStore,
        service: &VaultStore,
        vault: VaultId,
        epoch: u64,
    ) -> ServiceAccountGrant {
        let scope = ServiceScope::from_roles([(vault, Role::View)]).unwrap();
        ServiceAccountGrant::issue(
            &verified(service),
            ServiceAccountSpec::new(ServiceTokenId([8; 16]), epoch, NOW, NOW + 60, scope).unwrap(),
            (&issuer.identity_keys().unwrap(), &verified(issuer)),
        )
        .unwrap()
    }

    #[test]
    fn a_pin_refuses_an_older_grant_epoch_and_a_clock_that_went_back() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let (work, issuer) = (issuer.work, issuer.party.store);
        let (entries, share) = seal(&issuer, &service, work, &[]);
        let newer = grant_at(&issuer, &service, work, 2);
        let registry = db::registry(&issuer.connection).unwrap();
        let mut reader = service
            .service_reader(newer.clone(), &verified(&issuer), &registry, NOW + 5, None)
            .unwrap();
        reader.open_key(work, &entries, &share, NOW + 5).unwrap();
        let pin = reader.pin().clone();

        let open = |grant: &ServiceAccountGrant, now| {
            pinned_reader(&issuer, &service, grant, now, &pin)
                .unwrap()
                .open_key(work, &entries, &share, now)
                .map(drop)
        };
        assert_eq!(open(&newer, NOW + 6), Ok(()));
        let older = grant_at(&issuer, &service, work, 1);
        assert_eq!(open(&older, NOW + 6), Err(VaultError::Rollback));
        assert_eq!(open(&newer, NOW + 4), Err(VaultError::Rollback));
    }

    #[test]
    fn a_pin_refuses_an_older_or_forked_membership_log_and_an_older_vault_epoch() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let other = party(&key).store;
        let (work, mut issuer) = (issuer.work, issuer.party.store);
        let (first, share) = seal(&issuer, &service, work, &[]);
        let extend = |issuer: &VaultStore, member: &VaultStore| {
            let mut entries = first.clone();
            entries.extend(seal(issuer, member, work, &first).0);
            entries
        };
        let entries = extend(&issuer, &other);
        let forked = extend(&issuer, &party(&key).store);
        let work_grant = grant(&issuer, &service, work);
        let mut current = reader(&issuer, &service, work);
        current.open_key(work, &entries, &share, NOW).unwrap();
        let pin = current.pin().clone();
        let open = |entries: &[MembershipEntry]| {
            let mut reader = pinned_reader(&issuer, &service, &work_grant, NOW, &pin).unwrap();
            let opened = reader.open_key(work, entries, &share, NOW).map(drop);
            assert!(opened.is_ok() || *reader.pin() == pin);
            opened
        };
        assert_eq!(open(&entries), Ok(()));
        assert_eq!(open(&first), Err(VaultError::Rollback));
        assert_eq!(open(&forked), Err(VaultError::Fork));

        rotate(&mut issuer, &key);
        let (fresh, renewed) = seal(&issuer, &service, work, &entries);
        let mut later = entries.clone();
        later.extend(fresh);
        let renewed_grant = grant(&issuer, &service, work);
        let mut current = pinned_reader(&issuer, &service, &renewed_grant, NOW, &pin).unwrap();
        current.open_key(work, &later, &renewed, NOW).unwrap();
        let pin = current.pin().clone();
        let mut stale = pinned_reader(&issuer, &service, &renewed_grant, NOW, &pin).unwrap();
        assert_eq!(
            stale.open_key(work, &later, &share, NOW).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(*stale.pin(), pin);
    }

    #[test]
    fn a_pin_refuses_an_older_vault_commit_and_an_older_registry() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let (work, mut issuer) = (issuer.work, issuer.party.store);
        let (entries, share) = seal(&issuer, &service, work, &[]);
        let old = snapshot(&issuer, work);
        let old_registry = db::registry(&issuer.connection).unwrap();
        let item = issuer.items(work).unwrap()[0].0;
        issuer.trash_item(work, item).unwrap();
        let new = snapshot(&issuer, work);
        assert!(new.0.0 > old.0.0);

        let work_grant = grant(&issuer, &service, work);
        let mut current = reader(&issuer, &service, work);
        let opened = current.open_key(work, &entries, &share, NOW).unwrap();
        current
            .open_snapshot(&opened, new.0, &new.1, new.2)
            .unwrap();
        let pin = current.pin().clone();
        let mut stale = pinned_reader(&issuer, &service, &work_grant, NOW, &pin).unwrap();
        assert_eq!(
            stale.open_snapshot(&opened, old.0, &old.1, old.2).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(*stale.pin(), pin);

        rotate(&mut issuer, &key);
        let renewed = reader(&issuer, &service, work).pin().clone();
        assert_eq!(
            service
                .service_reader(
                    work_grant.clone(),
                    &VerifiedIdentity::registered(
                        work_grant.issuer(),
                        Registry::from_entries(old_registry.iter().map(Vec::as_slice))
                            .unwrap()
                            .published_identities()
                            .last()
                            .unwrap()
                            .keys()
                            .clone(),
                    ),
                    &old_registry,
                    NOW,
                    Some(renewed),
                )
                .err(),
            Some(VaultError::Rollback)
        );
    }

    #[test]
    fn a_damaged_or_foreign_pin_is_refused() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let other = party(&key).store;
        let (work, issuer) = (issuer.work, issuer.party.store);
        let pin = reader(&issuer, &service, work).pin().clone();
        let bytes = pin.to_cbor();
        assert_eq!(ServicePin::from_cbor(&bytes), Ok(pin.clone()));
        assert!(ServicePin::from_cbor(&bytes[..bytes.len() - 1]).is_err());
        assert!(ServicePin::from_cbor(&[]).is_err());
        let foreign = grant(&issuer, &other, work);
        assert!(!pin.belongs_to(&foreign));
        assert_eq!(
            pinned_reader(&issuer, &other, &foreign, NOW, &pin).err(),
            Some(VaultError::Tampered)
        );
    }
    #[test]
    fn a_pinned_issuer_is_followed_through_its_own_registry_and_no_other() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let (work, mut issuer) = (issuer.work, issuer.party.store);
        let trusted = verified(&issuer);
        let (mut entries, _) = seal(&issuer, &service, work, &[]);
        rotate(&mut issuer, &key);
        assert_ne!(verified(&issuer).fingerprint(), trusted.fingerprint());
        let (fresh, share) = seal(&issuer, &service, work, &entries);
        entries.extend(fresh);
        let registry = db::registry(&issuer.connection).unwrap();
        let read = |grant: ServiceAccountGrant, pinned: &VerifiedIdentity, registry: &[Vec<u8>]| {
            service.service_reader(grant, pinned, registry, NOW, None)
        };
        let renewed = grant(&issuer, &service, work);
        let mut followed = read(renewed.clone(), &trusted, &registry).unwrap();
        let opened = followed.open_key(work, &entries, &share, NOW).unwrap();
        let (head, commit, records) = snapshot(&issuer, work);
        assert!(
            followed
                .open_snapshot(&opened, head, &commit, records)
                .is_ok()
        );

        let unanchored = seal(&issuer, &service, work, &[]).0;
        assert_eq!(
            followed.open_key(work, &unanchored, &share, NOW).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            read(renewed, &trusted, &registry[..1]).err(),
            Some(VaultError::Tampered)
        );
        let forger = party(&key).store;
        let foreign = ServiceAccountGrant::issue(
            &verified(&service),
            ServiceAccountSpec::new(
                ServiceTokenId([7; 16]),
                2,
                NOW,
                NOW + 60,
                ServiceScope::from_roles([(work, Role::View)]).unwrap(),
            )
            .unwrap(),
            (&forger.identity_keys().unwrap(), &verified(&forger)),
        )
        .unwrap();
        assert_eq!(
            read(foreign, &trusted, &registry).err(),
            Some(VaultError::Tampered)
        );
        let registry = Registry::from_entries(registry.iter().map(Vec::as_slice)).unwrap();
        let (old, new) = (trusted.fingerprint(), verified(&issuer).fingerprint());
        assert!(registry.successor(old, old).is_some());
        assert!(registry.successor(old, new).is_some());
        assert!(registry.successor(new, old).is_none());
    }

    #[test]
    fn a_store_takes_a_service_write_only_under_its_own_live_edit_grant() {
        let key = FixedKey::fixed();
        let issuer = owner(&key);
        let service = party(&key).store;
        let stranger = party(&key).store;
        let (work, mut issuer) = (issuer.work, issuer.party.store);
        let item = issuer.items(work).unwrap()[0].0;
        let name = issuer.item(work, item).unwrap().item().fields()[0]
            .name()
            .to_owned();
        let kind = issuer.item(work, item).unwrap().item().fields()[0]
            .kind()
            .clone();
        let field = |value: &str| Field::text(&name, kind.clone(), value).unwrap();
        let granted = |signer: &VaultStore, vault: VaultId, role: Role| {
            ServiceAccountGrant::issue(
                &verified(&service),
                ServiceAccountSpec::new(
                    ServiceTokenId([7; 16]),
                    1,
                    NOW,
                    NOW + 60,
                    ServiceScope::from_roles([(vault, role)]).unwrap(),
                )
                .unwrap(),
                (&signer.identity_keys().unwrap(), &verified(signer)),
            )
            .unwrap()
        };
        let edit = granted(&issuer, work, Role::Edit);
        let (entries, share) = issuer
            .seal_service_vault(&edit, work, &verified(&issuer), &verified(&service), &[])
            .unwrap();
        let registry = db::registry(&issuer.connection).unwrap();
        let mut reader = service
            .service_reader(edit.clone(), &verified(&issuer), &registry, NOW, None)
            .unwrap();
        let opened = reader.open_key(work, &entries, &share, NOW).unwrap();
        let seal = |value: &str| {
            reader
                .seal_write(&opened, item, field(value), NOW + 1)
                .unwrap()
        };
        let current = |store: &VaultStore| {
            let record = store.item(work, item).unwrap();
            let field = record.item().field(&name).unwrap();
            field.as_text().unwrap().to_owned()
        };

        let first = seal("written by the pipeline");
        let before = current(&issuer);
        let service_id = verified(&service);
        for (grant, sender) in [
            (granted(&issuer, work, Role::View), &service_id),
            (
                granted(&issuer, issuer.personal_vault(), Role::Edit),
                &service_id,
            ),
            (granted(&stranger, work, Role::Edit), &service_id),
            (edit.clone(), &verified(&stranger)),
        ] {
            assert_eq!(
                issuer.receive_service_write(&grant, sender, &first),
                Ok(false)
            );
        }
        let mut forged = first.to_cbor();
        *forged.last_mut().unwrap() ^= 1;
        let forged = ServiceWrite::from_cbor(&forged).unwrap();
        assert_eq!(
            issuer.receive_service_write(&edit, &service_id, &forged),
            Ok(false)
        );
        assert_eq!(current(&issuer), before);
        assert!(
            reader
                .seal_write(&opened, item, field("late"), NOW + 60)
                .is_err()
        );

        let encoded = ServiceWrite::from_cbor(&first.to_cbor()).unwrap();
        assert_eq!(encoded, first);
        assert_eq!(
            issuer.receive_service_write(&edit, &service_id, &encoded),
            Ok(true)
        );
        assert_eq!(current(&issuer), "written by the pipeline");
        let head = issuer.sync_state().unwrap().vault_head(work);
        assert_eq!(
            issuer.receive_service_write(&edit, &service_id, &first),
            Ok(true)
        );
        assert_eq!(issuer.sync_state().unwrap().vault_head(work), head);

        let second = seal("after a key change");
        issuer.trash_item(work, item).unwrap();
        assert_eq!(
            issuer.receive_service_write(&edit, &service_id, &second),
            Ok(false)
        );
        issuer.restore_item(work, item).unwrap();
        rotate(&mut issuer, &key);
        assert_eq!(
            issuer.receive_service_write(&edit, &service_id, &second),
            Ok(false)
        );
        assert_eq!(
            issuer.receive_service_write(&granted(&issuer, work, Role::Edit), &service_id, &second),
            Ok(false)
        );
        assert_eq!(current(&issuer), "written by the pipeline");
    }
}
