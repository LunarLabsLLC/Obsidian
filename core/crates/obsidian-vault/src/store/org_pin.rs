use obsidian_crypto::{KEY_LEN, sha256};
use obsidian_keys::{
    DirectoryEntry, FINGERPRINT_LEN, Fingerprint, IdentityKeys, OrgId, OrgOwnerHandover,
    OrgOwnerRestart, OrgPolicy, OrgRecoveryKeyStatement, OrgRecoveryPublic, OrgRoster, PolicyRules,
    PublishedOrgRecoveryKey, VerifiedRoster,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use super::emergency::{fingerprint, slot_change};
use super::{ORG_PINS_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode};
use crate::registry::{Hash, Registry};
use crate::{ID_LEN, VaultError};

pub const MAX_ORG_PINS: usize = 64;
const MAX_PINS_LEN: usize = 512 * 1024;
const PINS_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartedOwner {
    pub trusted: Fingerprint,
    pub newest: Fingerprint,
    pub policy: (u64, Hash),
    pub rules: PolicyRules,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgottenOwner {
    pub own_key: Option<Fingerprint>,
    pub known_policy: u64,
    pub known_recovery_key: Option<u64>,
    pub policy: (u64, Hash),
    pub rules: PolicyRules,
    pub recovery_key: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedOrg {
    pub owner: Fingerprint,
    pub owner_compared: bool,
    pub policy: u64,
    pub recovery_key: Option<(u64, Hash)>,
    pub signed_handover: Option<Fingerprint>,
    pub signed_restart: Option<Fingerprint>,
    pub forgotten: bool,
    pub state: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OrgTrustError {
    #[error("the organization owner's fingerprint is not known on this device")]
    OwnerUnknown,
    #[error("the organization owner's keys do not match the fingerprint")]
    OwnerMismatch,
    #[error(
        "the organization belongs to your account but is owned by keys this device does not have"
    )]
    OwnerKeyMissing,
    #[error("the organization owner started again with new keys that nobody confirmed here")]
    OwnerRestarted(RestartedOwner),
    #[error("this device forgot the organization and nobody confirmed its owner here since")]
    OwnerForgotten(ForgottenOwner),
    #[error("the organization policy is not the one that was confirmed")]
    PolicyNotConfirmed {
        policy: (u64, Hash),
        rules: PolicyRules,
    },
    #[error("the {0} is not signed by the organization owner")]
    Unverified(&'static str),
    #[error("the {0} is older than, or conflicts with, the one this device saw before")]
    Rollback(&'static str),
    #[error(transparent)]
    Store(#[from] VaultError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgRecoveryKeyTrust {
    Missing,
    NotVerified(OrgRecoveryPublic),
    Verified { key: OrgRecoveryPublic, seq: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerHandover {
    Current,
    Due,
    Signed {
        recovery_key: Option<Fingerprint>,
        last: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerRestart {
    KeyHeld,
    Unconfirmed { known_key: bool },
    Signed(Box<OrgOwnerRestart>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgView {
    pub roster: VerifiedRoster,
    pub policy: OrgPolicy,
    pub recovery_key: OrgRecoveryKeyTrust,
    pub first_seen: bool,
    pub replaced_owner: Option<Fingerprint>,
    pub restarted: bool,
    pub owner_compared: bool,
    pub handover: OwnerHandover,
    pub policy_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrgPin {
    org: OrgId,
    owner_fp: Fingerprint,
    followed: bool,
    policy: (u64, Hash),
    forgotten: bool,
    unconfirmed: bool,
    recovery_key: Option<(u64, Hash)>,
    handover: Option<OrgOwnerHandover>,
    restart: Option<OrgOwnerRestart>,
}

impl OrgPin {
    fn signed_policy(&self) -> Option<Hash> {
        let handover = self.handover.as_ref().map(OrgOwnerHandover::policy);
        let restart = self.restart.as_ref().map(OrgOwnerRestart::policy);
        handover.or(restart).map(OrgPolicy::hash)
    }

    fn saved(&self) -> SavedOrg {
        let handover = self.handover.as_ref().map(OrgOwnerHandover::entry);
        let restart = self.restart.as_ref().map(OrgOwnerRestart::entry);
        SavedOrg {
            owner: self.owner_fp,
            owner_compared: !self.followed && restart.is_none(),
            policy: self.policy.0,
            recovery_key: self.recovery_key,
            signed_handover: handover.map(DirectoryEntry::fingerprint),
            signed_restart: restart.map(DirectoryEntry::fingerprint),
            forgotten: self.forgotten,
            state: sha256(&encode(&WirePin::of(self))),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct OrgPins {
    pins: Vec<OrgPin>,
    unlisted: bool,
}

impl OrgPins {
    fn needed_keys(&self, registry: &Registry) -> Vec<Fingerprint> {
        let history = registry.identity_history();
        let restarted = |pin: &OrgPin| Some(pin.restart.as_ref()?.entry().fingerprint());
        let mut needed: Vec<_> = self.pins.iter().map(|pin| pin.owner_fp).collect();
        needed.extend(self.pins.iter().filter_map(restarted));
        let unsent_restart = self.pins.iter().any(|pin| pin.restart.is_some());
        let oldest = match self.unlisted || unsent_restart {
            true => 0,
            false => history
                .iter()
                .position(|key| needed.contains(key))
                .unwrap_or(history.len()),
        };
        needed.extend(history[oldest..].iter().rev());
        needed
    }

    fn of(&self, org: OrgId) -> Option<&OrgPin> {
        self.pins.iter().find(|pin| pin.org == org)
    }

    fn put(&mut self, pin: OrgPin) -> Result<(), VaultError> {
        match self.pins.binary_search_by_key(&pin.org, |pin| pin.org) {
            Ok(index) => self.pins[index] = pin,
            Err(_) if self.pins.len() >= MAX_ORG_PINS => return Err(VaultError::TooLarge),
            Err(index) => self.pins.insert(index, pin),
        }
        Ok(())
    }
}

impl VaultStore {
    pub fn saved_org(&self, org: OrgId) -> Result<Option<SavedOrg>, VaultError> {
        Ok(read_pins(&self.connection)?.of(org).map(OrgPin::saved))
    }

    pub fn forget_org(&mut self, org: OrgId, state: Hash) -> Result<(), VaultError> {
        let mut saved = read_pins(&self.connection)?;
        let pin = saved
            .pins
            .iter_mut()
            .find(|pin| pin.org == org)
            .ok_or(VaultError::NotFound)?;
        if pin.saved().state != state {
            return Err(VaultError::Stale);
        }
        pin.forgotten = true;
        saved.unlisted = true;
        self.write_org_pins(&saved)
    }

    pub fn receive_org(
        &mut self,
        org: OrgId,
        owner_fp: Option<Fingerprint>,
        roster: &OrgRoster,
        policy: OrgPolicy,
        recovery_key: Option<PublishedOrgRecoveryKey>,
    ) -> Result<OrgView, OrgTrustError> {
        self.receive(org, (owner_fp, None), roster, policy, recovery_key)
    }

    pub fn confirm_org_owner(
        &mut self,
        org: OrgId,
        (owner_fp, confirmed_policy): (Fingerprint, Hash),
        roster: &OrgRoster,
        policy: OrgPolicy,
        recovery_key: Option<PublishedOrgRecoveryKey>,
    ) -> Result<OrgView, OrgTrustError> {
        if owner_fp != roster.owner_key().fingerprint() {
            return Err(OrgTrustError::OwnerMismatch);
        }
        let confirmed = (Some(owner_fp), Some(confirmed_policy));
        self.receive(org, confirmed, roster, policy, recovery_key)
    }

    fn receive(
        &mut self,
        org: OrgId,
        (owner_fp, confirmed_policy): (Option<Fingerprint>, Option<Hash>),
        roster: &OrgRoster,
        policy: OrgPolicy,
        recovery_key: Option<PublishedOrgRecoveryKey>,
    ) -> Result<OrgView, OrgTrustError> {
        let mut saved = read_pins(&self.connection)?;
        let known = saved.of(org).cloned();
        let forgotten = known.as_ref().filter(|pin| pin.forgotten);
        let pinned = known.as_ref().filter(|pin| !pin.forgotten);
        let newest = roster.owner_key().fingerprint();
        let own = roster.owner() == self.own_account();
        if own && self.held_identity(newest)?.is_none() {
            return Err(OrgTrustError::OwnerKeyMissing);
        }
        if owner_fp.is_some_and(|given| match forgotten {
            Some(_) => given != newest,
            None => !roster.names_owner_key(given),
        }) {
            return Err(OrgTrustError::OwnerMismatch);
        }
        let trusted = pinned
            .map(|pin| pin.owner_fp)
            .or(owner_fp)
            .or((own || forgotten.is_some()).then_some(newest))
            .ok_or(OrgTrustError::OwnerUnknown)?;
        let published = roster;
        let restarted = roster.restarted_since(trusted);
        if !restarted && owner_fp.is_some_and(|given| roster.restarted_since(given)) {
            return Err(OrgTrustError::OwnerMismatch);
        }
        let roster = roster
            .verify_out_of_band(org, if restarted { &newest } else { &trusted })
            .map_err(|_| OrgTrustError::OwnerMismatch)?;
        let replaced_owner = (trusted != newest).then_some(trusted);
        let owner_compared = own
            || owner_fp == Some(newest)
            || (replaced_owner.is_none() && pinned.is_some_and(|pin| !pin.followed));
        policy
            .verify(&roster)
            .map_err(|_| OrgTrustError::Unverified("organization policy"))?;
        let policy_head = (policy.seq(), policy.hash());
        advance(
            pinned.map(|pin| pin.policy),
            Some(policy_head),
            "organization policy",
        )?;
        let held = match &recovery_key {
            Some(PublishedOrgRecoveryKey::Signed(statement)) => Some(statement.clone()),
            Some(PublishedOrgRecoveryKey::Unsigned(_)) | None => None,
        };
        let (trust, key_head) = match recovery_key {
            None => (OrgRecoveryKeyTrust::Missing, None),
            Some(PublishedOrgRecoveryKey::Unsigned(key)) => {
                (OrgRecoveryKeyTrust::NotVerified(key), None)
            }
            Some(PublishedOrgRecoveryKey::Signed(statement)) => {
                let key = statement
                    .verify(&roster)
                    .map_err(|_| OrgTrustError::Unverified("organization recovery key"))?
                    .clone();
                let seq = statement.seq();
                (
                    OrgRecoveryKeyTrust::Verified { key, seq },
                    Some((seq, statement.hash())),
                )
            }
        };
        advance(
            pinned
                .filter(|pin| pin.owner_fp == newest)
                .and_then(|pin| pin.recovery_key),
            key_head,
            "organization recovery key",
        )?;
        let rules = policy.rules();
        if let Some(pin) = forgotten
            && confirmed_policy != Some(policy_head.1)
        {
            return Err(OrgTrustError::OwnerForgotten(ForgottenOwner {
                own_key: own.then_some(newest),
                known_policy: pin.policy.0,
                known_recovery_key: pin.recovery_key.map(|(seq, _)| seq),
                policy: policy_head,
                rules,
                recovery_key: key_head.map(|(seq, _)| seq),
            }));
        }
        let must_confirm = restarted && !own;
        if confirmed_policy.map_or(must_confirm, |hash| hash != policy_head.1) {
            return Err(match must_confirm {
                true => OrgTrustError::OwnerRestarted(RestartedOwner {
                    trusted,
                    newest,
                    policy: policy_head,
                    rules,
                }),
                false => OrgTrustError::PolicyNotConfirmed {
                    policy: policy_head,
                    rules,
                },
            });
        }
        let first_seen = pinned.is_none_or(|pin| pin.recovery_key.is_none() && key_head.is_some());
        let signed = known
            .as_ref()
            .filter(|pin| pin.owner_fp == newest)
            .and_then(|pin| pin.handover.clone());
        let current = fingerprint(&self.identity_keys()?);
        let handover = match &signed {
            _ if !own || current == newest => OwnerHandover::Current,
            Some(signed)
                if signed.admitted_by(published, &policy, held.as_ref())
                    || signed.settles_recovery_key(held.as_ref()) =>
            {
                OwnerHandover::Signed {
                    recovery_key: signed.recovery_key().map(|key| key.key().fingerprint()),
                    last: signed.entry().fingerprint() == current,
                }
            }
            Some(_) | None => OwnerHandover::Due,
        };
        let next = OrgPin {
            org,
            owner_fp: newest,
            followed: !owner_compared,
            policy: policy_head,
            forgotten: false,
            unconfirmed: own
                && pinned.is_none_or(|pin| match pin.policy == policy_head {
                    true => pin.unconfirmed,
                    false => pin.signed_policy() != Some(policy_head.1),
                }),
            recovery_key: key_head,
            handover: signed,
            restart: None,
        };
        let policy_confirmed = !next.unconfirmed;
        if known.as_ref() != Some(&next) {
            saved.put(next)?;
            self.write_org_pins(&saved)?;
        }
        Ok(OrgView {
            roster,
            policy,
            recovery_key: trust,
            first_seen,
            replaced_owner,
            restarted,
            owner_compared,
            handover,
            policy_confirmed,
        })
    }

    pub fn sign_org_handover(
        &mut self,
        roster: &OrgRoster,
        policy: &OrgPolicy,
        held: Option<&OrgRecoveryKeyStatement>,
        carried: Option<&OrgRecoveryPublic>,
    ) -> Result<Option<OrgOwnerHandover>, OrgTrustError> {
        let newest = roster.owner_key().fingerprint();
        if newest == fingerprint(&self.identity_keys()?) {
            return Ok(None);
        }
        let current = self
            .held_identity(newest)?
            .ok_or(OrgTrustError::OwnerKeyMissing)?;
        let mut saved = read_pins(&self.connection)?;
        let pin = saved
            .pins
            .iter_mut()
            .find(|pin| pin.org == roster.org() && pin.owner_fp == newest && !pin.forgotten)
            .ok_or(OrgTrustError::OwnerUnknown)?;
        let (next, carried) = match &pin.handover {
            Some(signed) if signed.admitted_by(roster, policy, held) => {
                return Ok(Some(signed.clone()));
            }
            Some(signed) => {
                let next = self
                    .held_identity(signed.entry().fingerprint())?
                    .ok_or(OrgTrustError::OwnerKeyMissing)?;
                let settled = signed.settles_recovery_key(held);
                let kept = signed.recovery_key().map(OrgRecoveryKeyStatement::key);
                (next, if settled { kept } else { carried })
            }
            None => (self.identity_after(newest)?, carried),
        };
        let handover = OrgOwnerHandover::sign(roster, policy, held, carried, (&current, &next))
            .map_err(VaultError::from)?;
        pin.handover = Some(handover.clone());
        pin.unconfirmed = false;
        self.write_org_pins(&saved)?;
        Ok(Some(handover))
    }

    pub fn sign_org_restart(
        &mut self,
        org: OrgId,
        roster: &OrgRoster,
        policy: &OrgPolicy,
        recovery_key: Option<&OrgRecoveryPublic>,
        confirmed_policy: Option<Hash>,
    ) -> Result<OwnerRestart, OrgTrustError> {
        if roster.org() != org || roster.owner() != self.own_account() {
            return Err(OrgTrustError::OwnerMismatch);
        }
        let replaced = roster.owner_key().fingerprint();
        if self.held_identity(replaced)?.is_some() {
            return Ok(OwnerRestart::KeyHeld);
        }
        let mut saved = read_pins(&self.connection)?;
        let known = saved.of(org);
        let pinned = known.filter(|pin| !pin.forgotten);
        if pinned.is_some_and(|pin| !roster.names_owner_key(pin.owner_fp)) {
            return Err(OrgTrustError::OwnerMismatch);
        }
        roster
            .admits_policy(policy)
            .map_err(|_| OrgTrustError::Unverified("organization policy"))?;
        let policy_head = (policy.seq(), policy.hash());
        advance(
            pinned.map(|pin| pin.policy),
            Some(policy_head),
            "organization policy",
        )?;
        let signed = known.and_then(|pin| pin.restart.clone());
        if let Some(signed) = &signed
            && pinned.is_some()
            && signed.admitted_by(roster, policy, recovery_key)
        {
            return Ok(OwnerRestart::Signed(Box::new(signed.clone())));
        }
        if confirmed_policy != Some(policy_head.1) {
            let known_key = self.registry.identity_history().contains(&replaced);
            return Ok(OwnerRestart::Unconfirmed { known_key });
        }
        let promised = signed
            .map(|signed| self.held_identity(signed.entry().fingerprint()))
            .transpose()?
            .flatten();
        let next = promised.map_or_else(|| self.identity_keys(), Ok)?;
        let restart =
            OrgOwnerRestart::sign(roster, policy, recovery_key, &next).map_err(VaultError::from)?;
        saved.put(OrgPin {
            org,
            owner_fp: replaced,
            followed: false,
            policy: policy_head,
            forgotten: false,
            unconfirmed: false,
            recovery_key: None,
            handover: None,
            restart: Some(restart.clone()),
        })?;
        self.write_org_pins(&saved)?;
        Ok(OwnerRestart::Signed(Box::new(restart)))
    }

    fn identity_after(&self, replaced: Fingerprint) -> Result<IdentityKeys, VaultError> {
        let history = self.registry.identity_history();
        let later = history.iter().skip_while(|key| **key != replaced).skip(1);
        for key in later {
            if let Some(keys) = self.held_identity(*key)? {
                return Ok(keys);
            }
        }
        self.identity_keys()
    }

    pub fn keep_replaced_keys(&mut self, unlisted: bool) -> Result<(), VaultError> {
        let mut saved = read_pins(&self.connection)?;
        if saved.unlisted == unlisted {
            return Ok(());
        }
        saved.unlisted = unlisted;
        self.write_org_pins(&saved)
    }

    fn write_org_pins(&mut self, saved: &OrgPins) -> Result<(), VaultError> {
        let slot = (*saved != OrgPins::default()).then(|| encode_pins(saved));
        self.apply(vec![
            slot_change(ORG_PINS_SLOT, slot),
            self.keep_identities_for_orgs(saved.needed_keys(&self.registry))?,
        ])
    }
}

pub(super) fn org_owner_keys(
    connection: &Connection,
    registry: &Registry,
) -> Result<Vec<Fingerprint>, VaultError> {
    Ok(read_pins(connection)?.needed_keys(registry))
}

fn advance(
    pinned: Option<(u64, Hash)>,
    offered: Option<(u64, Hash)>,
    what: &'static str,
) -> Result<(), OrgTrustError> {
    let Some((seq, hash)) = pinned else {
        return Ok(());
    };
    match offered {
        Some((next, _)) if next > seq => Ok(()),
        Some((next, same)) if next == seq && same == hash => Ok(()),
        _ => Err(OrgTrustError::Rollback(what)),
    }
}

fn read_pins(connection: &Connection) -> Result<OrgPins, VaultError> {
    match db::slot(connection, ORG_PINS_SLOT)? {
        Some(bytes) => decode_pins(&bytes),
        None => Ok(OrgPins::default()),
    }
}

fn encode_pins(saved: &OrgPins) -> Vec<u8> {
    encode(&WirePins {
        v: PINS_VERSION,
        unlisted: saved.unlisted,
        pins: saved.pins.iter().map(WirePin::of).collect(),
    })
}

fn decode_pins(bytes: &[u8]) -> Result<OrgPins, VaultError> {
    let wire: WirePins = decode_canonical(bytes, MAX_PINS_LEN)?;
    if wire.v != PINS_VERSION
        || (wire.pins.is_empty() && !wire.unlisted)
        || wire.pins.len() > MAX_ORG_PINS
        || wire
            .pins
            .windows(2)
            .any(|pair| pair[0].org.as_slice() >= pair[1].org.as_slice())
    {
        return Err(VaultError::Tampered);
    }
    let pins = wire
        .pins
        .into_iter()
        .map(|pin| {
            Ok(OrgPin {
                org: OrgId(pin.org.into_array()),
                owner_fp: Fingerprint(pin.owner_fp.into_array()),
                followed: pin.followed,
                policy: pin.policy.head(),
                forgotten: pin.forgotten,
                unconfirmed: pin.unconfirmed,
                recovery_key: pin.recovery_key.map(WireHead::head),
                handover: pin
                    .handover
                    .map(|handover| OrgOwnerHandover::from_cbor(&handover))
                    .transpose()
                    .map_err(|_| VaultError::Tampered)?,
                restart: pin
                    .restart
                    .map(|restart| OrgOwnerRestart::from_cbor(&restart))
                    .transpose()
                    .map_err(|_| VaultError::Tampered)?,
            })
        })
        .collect::<Result<_, VaultError>>()?;
    Ok(OrgPins {
        pins,
        unlisted: wire.unlisted,
    })
}

#[derive(Serialize, Deserialize)]
struct WirePins {
    v: u64,
    pins: Vec<WirePin>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unlisted: bool,
}

#[derive(Serialize, Deserialize)]
struct WirePin {
    org: ByteArray<ID_LEN>,
    policy: WireHead,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restart: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    followed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handover: Option<ByteBuf>,
    owner_fp: ByteArray<FINGERPRINT_LEN>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    forgotten: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unconfirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_key: Option<WireHead>,
}

impl WirePin {
    fn of(pin: &OrgPin) -> Self {
        let restart = pin.restart.as_ref().map(OrgOwnerRestart::to_cbor);
        let handover = pin.handover.as_ref().map(OrgOwnerHandover::to_cbor);
        Self {
            org: ByteArray::new(pin.org.0),
            policy: WireHead::of(pin.policy),
            restart: restart.map(ByteBuf::from),
            followed: pin.followed,
            handover: handover.map(ByteBuf::from),
            owner_fp: ByteArray::new(pin.owner_fp.0),
            forgotten: pin.forgotten,
            unconfirmed: pin.unconfirmed,
            recovery_key: pin.recovery_key.map(WireHead::of),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireHead {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

impl WireHead {
    fn of((seq, hash): (u64, Hash)) -> Self {
        Self {
            seq,
            hash: ByteArray::new(hash),
        }
    }

    fn head(self) -> (u64, Hash) {
        (self.seq, self.hash.into_array())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use obsidian_account::AccountId;
    use obsidian_keys::{IdentityKeys, OrgRecoveryKey, OrgRecoveryKeyStatement, PolicyRules};

    use super::*;
    use crate::store::emergency::{MAX_RETAINED_KEYS, MAX_RETAINED_LEN};
    use crate::store::tests::{FixedKey, Fixture, fixture};
    use crate::store::{
        Change, EMERGENCY_KEYS_SLOT, Protection, RecoveryKey, Rotation, RotationRecovery, Unlock,
    };

    mod forget;

    const ORG: OrgId = OrgId([0x31; ID_LEN]);
    const RULES: PolicyRules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };

    struct Org {
        keys: IdentityKeys,
        entry: DirectoryEntry,
        roster: OrgRoster,
        policy: OrgPolicy,
        ork: OrgRecoveryKey,
    }

    impl Org {
        fn owned_by(account: u8) -> Self {
            Self::owned_with(
                AccountId([account; ID_LEN]),
                IdentityKeys::generate().unwrap(),
            )
        }

        fn owned_with(account: AccountId, keys: IdentityKeys) -> Self {
            let entry = DirectoryEntry::first(account, &keys);
            let owner = (&keys, &entry);
            Self {
                roster: OrgRoster::create(ORG, "Acme", owner).unwrap(),
                policy: OrgPolicy::sign(ORG, 1, RULES, owner).unwrap(),
                ork: OrgRecoveryKey::generate(ORG).unwrap(),
                entry,
                keys,
            }
        }

        fn fingerprint(&self) -> Fingerprint {
            self.entry.fingerprint()
        }

        fn signed(&self, seq: u64) -> PublishedOrgRecoveryKey {
            self.signing(self.ork.public(), seq)
        }

        fn signing(&self, key: &OrgRecoveryPublic, seq: u64) -> PublishedOrgRecoveryKey {
            PublishedOrgRecoveryKey::Signed(
                OrgRecoveryKeyStatement::sign(key, seq, (&self.keys, &self.entry)).unwrap(),
            )
        }

        fn unsigned(&self) -> PublishedOrgRecoveryKey {
            PublishedOrgRecoveryKey::Unsigned(self.ork.public().clone())
        }

        fn next_policy(&self) -> OrgPolicy {
            self.policy
                .advance(RULES, (&self.keys, &self.entry))
                .unwrap()
        }

        fn take(&mut self, handover: &OrgOwnerHandover, held: &PublishedOrgRecoveryKey) {
            let PublishedOrgRecoveryKey::Signed(held) = held else {
                panic!("the published key is not signed");
            };
            self.roster = self
                .roster
                .hand_over(&self.policy, Some(held), handover)
                .unwrap();
            self.entry = handover.entry().clone();
            self.policy = handover.policy().clone();
        }

        fn hand_over(&mut self, seq: u64) {
            let next = IdentityKeys::generate().unwrap();
            let held = self.signed(seq);
            let PublishedOrgRecoveryKey::Signed(statement) = &held else {
                unreachable!()
            };
            let handover = OrgOwnerHandover::sign(
                &self.roster,
                &self.policy,
                Some(statement),
                Some(statement.key()),
                (&self.keys, &next),
            )
            .unwrap();
            self.take(&handover, &held);
            self.keys = next;
        }

        fn receive(
            &self,
            member: &mut VaultStore,
            owner_fp: Option<Fingerprint>,
            key: Option<PublishedOrgRecoveryKey>,
        ) -> Result<OrgView, OrgTrustError> {
            member.receive_org(ORG, owner_fp, &self.roster, self.policy.clone(), key)
        }
    }

    fn member(key: &FixedKey) -> (Fixture, VaultStore) {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let store = VaultStore::create(&fixture.path, Protection::Device(key)).unwrap();
        (fixture, store)
    }

    fn pins(member: &VaultStore) -> Vec<OrgPin> {
        read_pins(&member.connection).unwrap().pins
    }

    fn sign(
        owner: &mut VaultStore,
        org: &Org,
        held: Option<&PublishedOrgRecoveryKey>,
    ) -> Result<Option<OrgOwnerHandover>, OrgTrustError> {
        let held = match held {
            Some(PublishedOrgRecoveryKey::Signed(statement)) => Some(statement),
            _ => None,
        };
        let carried = held.map(OrgRecoveryKeyStatement::key);
        owner.sign_org_handover(&org.roster, &org.policy, held, carried)
    }

    fn retained(store: &VaultStore) -> Option<usize> {
        db::slot(&store.connection, EMERGENCY_KEYS_SLOT)
            .unwrap()
            .map(|bytes| bytes.len())
    }

    fn owner(key: &FixedKey) -> (Fixture, VaultStore, RecoveryKey, Org) {
        let (fixture, mut owner) = member(key);
        let recovery_key = owner.create_recovery_key().unwrap();
        owner.mark_recovery_key_displayed().unwrap();
        let org = Org::owned_with(owner.own_account(), owner.identity_keys().unwrap());
        (fixture, owner, recovery_key, org)
    }

    fn own_fingerprint(owner: &VaultStore) -> Fingerprint {
        fingerprint(&owner.identity_keys().unwrap())
    }

    const KEY_ROLLBACK: OrgTrustError = OrgTrustError::Rollback("organization recovery key");
    const POLICY_ROLLBACK: OrgTrustError = OrgTrustError::Rollback("organization policy");

    #[test]
    fn an_org_is_trusted_only_through_its_owners_fingerprint() {
        let key = FixedKey::fixed();
        let (_fixture, mut member) = member(&key);
        let org = Org::owned_by(1);
        let impostor = Org::owned_by(1);
        assert_eq!(
            org.receive(&mut member, None, Some(org.signed(1))),
            Err(OrgTrustError::OwnerUnknown)
        );
        assert_eq!(
            org.receive(
                &mut member,
                Some(impostor.fingerprint()),
                Some(org.signed(1))
            ),
            Err(OrgTrustError::OwnerMismatch)
        );
        assert!(pins(&member).is_empty());

        let view = org
            .receive(&mut member, Some(org.fingerprint()), Some(org.signed(1)))
            .unwrap();
        assert_eq!(
            view.recovery_key,
            OrgRecoveryKeyTrust::Verified {
                key: org.ork.public().clone(),
                seq: 1
            }
        );
        assert!(view.first_seen);
        assert_eq!(
            org.receive(&mut member, None, Some(org.signed(1))),
            Ok(OrgView {
                first_seen: false,
                ..view
            })
        );
        let before = pins(&member);
        for given in [None, Some(impostor.fingerprint())] {
            assert_eq!(
                impostor.receive(&mut member, given, Some(impostor.signed(2))),
                Err(OrgTrustError::OwnerMismatch)
            );
        }
        assert_eq!(pins(&member), before);
    }

    #[test]
    fn a_substituted_recovery_key_or_policy_is_refused_and_an_unsigned_key_is_never_verified() {
        let key = FixedKey::fixed();
        let (_fixture, mut member) = member(&key);
        let org = Org::owned_by(1);
        let attacker = Org::owned_by(1);
        let owner_fp = Some(org.fingerprint());
        assert_eq!(
            org.receive(
                &mut member,
                owner_fp,
                Some(attacker.signing(attacker.ork.public(), 1))
            ),
            Err(OrgTrustError::Unverified("organization recovery key"))
        );
        assert_eq!(
            member.receive_org(
                ORG,
                owner_fp,
                &org.roster,
                attacker.policy.clone(),
                Some(org.signed(1))
            ),
            Err(OrgTrustError::Unverified("organization policy"))
        );
        assert!(pins(&member).is_empty());

        for published in [org.unsigned(), attacker.unsigned()] {
            let shown = published.key().clone();
            assert_eq!(
                org.receive(&mut member, owner_fp, Some(published))
                    .unwrap()
                    .recovery_key,
                OrgRecoveryKeyTrust::NotVerified(shown)
            );
        }
        assert_eq!(
            org.receive(&mut member, None, None).unwrap().recovery_key,
            OrgRecoveryKeyTrust::Missing
        );
        assert!(!org.receive(&mut member, None, None).unwrap().first_seen);
        assert!(
            org.receive(&mut member, None, Some(org.signed(1)))
                .unwrap()
                .first_seen
        );
        for published in [None, Some(org.unsigned()), Some(attacker.unsigned())] {
            assert_eq!(org.receive(&mut member, None, published), Err(KEY_ROLLBACK));
        }
    }

    #[test]
    fn an_older_key_or_policy_is_refused_also_after_reopening_the_vault() {
        let key = FixedKey::fixed();
        let (fixture, mut member) = member(&key);
        let mut org = Org::owned_by(1);
        let other = OrgRecoveryKey::generate(ORG).unwrap();
        let first_policy = org.policy.clone();
        org.receive(&mut member, Some(org.fingerprint()), Some(org.signed(1)))
            .unwrap();
        org.policy = org.next_policy();
        let current = org.signing(other.public(), 3);
        org.receive(&mut member, None, Some(current.clone()))
            .unwrap();

        drop(member);
        let mut member = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        for replayed in [org.signed(1), org.signed(2), org.signed(3), org.unsigned()] {
            assert_eq!(
                org.receive(&mut member, None, Some(replayed)),
                Err(KEY_ROLLBACK)
            );
        }
        let same_seq = first_policy
            .advance(
                PolicyRules {
                    mfa_required: false,
                    external_sharing: true,
                },
                (&org.keys, &org.entry),
            )
            .unwrap();
        for stale in [first_policy, same_seq] {
            assert_eq!(
                member.receive_org(ORG, None, &org.roster, stale, Some(current.clone())),
                Err(POLICY_ROLLBACK)
            );
        }
        org.receive(&mut member, None, Some(current)).unwrap();
        org.receive(&mut member, None, Some(org.signed(4))).unwrap();
    }

    #[test]
    fn a_member_follows_the_new_owner_key_sees_it_once_and_is_asked_to_compare() {
        let key = FixedKey::fixed();
        let (fixture, mut member) = member(&key);
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let view = org
            .receive(&mut member, Some(first), Some(org.signed(1)))
            .unwrap();
        assert_eq!((view.replaced_owner, view.owner_compared), (None, true));
        org.hand_over(1);
        let view = org.receive(&mut member, None, Some(org.signed(2))).unwrap();
        assert_eq!(view.replaced_owner, Some(first));
        assert_eq!(view.roster.owner().fingerprint(), org.fingerprint());
        assert!(!view.owner_compared && !view.first_seen);
        drop(member);
        let mut member = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        for given in [None, Some(first)] {
            let view = org
                .receive(&mut member, given, Some(org.signed(2)))
                .unwrap();
            assert_eq!((view.replaced_owner, view.owner_compared), (None, false));
        }
        let stranger = Org::owned_by(1).fingerprint();
        assert_eq!(
            org.receive(&mut member, Some(stranger), Some(org.signed(2))),
            Err(OrgTrustError::OwnerMismatch)
        );
        for given in [Some(org.fingerprint()), None] {
            let view = org
                .receive(&mut member, given, Some(org.signed(2)))
                .unwrap();
            assert_eq!((view.replaced_owner, view.owner_compared), (None, true));
        }
    }

    #[test]
    fn a_member_offline_during_several_changes_follows_them_and_a_new_device_accepts_an_old_fingerprint()
     {
        let key = FixedKey::fixed();
        let (_fixture, mut offline) = member(&key);
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        org.receive(&mut offline, Some(first), Some(org.signed(1)))
            .unwrap();
        org.hand_over(1);
        org.hand_over(2);
        org.hand_over(3);
        let current = org.signed(4);
        let view = org
            .receive(&mut offline, Some(org.fingerprint()), Some(current.clone()))
            .unwrap();
        assert_eq!(
            (view.replaced_owner, view.owner_compared),
            (Some(first), true)
        );
        let (_other, mut fresh) = member(&key);
        assert_eq!(
            org.receive(&mut fresh, None, Some(current.clone())),
            Err(OrgTrustError::OwnerUnknown)
        );
        let view = org.receive(&mut fresh, Some(first), Some(current)).unwrap();
        assert_eq!(
            (view.replaced_owner, view.owner_compared),
            (Some(first), false)
        );
        assert_eq!(pins(&fresh)[0].owner_fp, org.fingerprint());
    }

    #[test]
    fn a_shorter_or_forked_chain_and_anything_by_the_replaced_key_are_refused_after_following() {
        let key = FixedKey::fixed();
        let (_fixture, mut member) = member(&key);
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let (roster, policy, held) = (org.roster.clone(), org.policy.clone(), org.signed(1));
        let PublishedOrgRecoveryKey::Signed(statement) = &held else {
            unreachable!()
        };
        let thief = IdentityKeys::generate().unwrap();
        let carried = Some(statement.key());
        let signers = (&org.keys, &thief);
        let theft =
            OrgOwnerHandover::sign(&roster, &policy, Some(statement), carried, signers).unwrap();
        let late_policy = org.next_policy();
        let late_key = org.signed(3);
        org.receive(&mut member, Some(first), Some(held.clone()))
            .unwrap();
        org.hand_over(1);
        org.receive(&mut member, None, Some(org.signed(2))).unwrap();
        let before = pins(&member);
        let forked = roster.hand_over(&policy, Some(statement), &theft).unwrap();
        let thief_fp = theft.entry().fingerprint();
        let stolen = theft
            .recovery_key()
            .cloned()
            .map(PublishedOrgRecoveryKey::Signed);
        for given in [None, Some(first), Some(thief_fp)] {
            assert_eq!(
                member.receive_org(ORG, given, &roster, late_policy.clone(), Some(held.clone())),
                Err(OrgTrustError::OwnerMismatch)
            );
            assert_eq!(
                member.receive_org(ORG, given, &forked, theft.policy().clone(), stolen.clone()),
                Err(OrgTrustError::OwnerMismatch)
            );
        }
        assert_eq!(
            member.receive_org(ORG, None, &org.roster, late_policy, Some(org.signed(2))),
            Err(OrgTrustError::Unverified("organization policy"))
        );
        assert_eq!(
            org.receive(&mut member, None, Some(late_key)),
            Err(OrgTrustError::Unverified("organization recovery key"))
        );
        assert_eq!(pins(&member), before);
    }

    fn rotate(store: &mut VaultStore, key: &FixedKey, recovery_key: &RecoveryKey) {
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(recovery_key),
                device_key: Some(key),
                password: None,
            })
            .unwrap();
    }

    #[test]
    fn the_owner_keeps_replaced_keys_and_hands_over_one_key_change_at_a_time() {
        let key = FixedKey::fixed();
        let (fixture, mut owner, recovery_key, mut org) = owner(&key);
        let mut held = org.signed(1);
        let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
        assert!(view.owner_compared);
        assert_eq!(view.handover, OwnerHandover::Current);
        assert_eq!(sign(&mut owner, &org, Some(&held)), Ok(None));
        rotate(&mut owner, &key, &recovery_key);
        let second = own_fingerprint(&owner);
        rotate(&mut owner, &key, &recovery_key);
        let third = own_fingerprint(&owner);
        drop(owner);
        let mut owner = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert!(retained(&owner).unwrap() / 2 * MAX_RETAINED_KEYS <= MAX_RETAINED_LEN);
        for next in [second, third] {
            let replaced = org.fingerprint();
            let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
            assert_eq!(view.handover, OwnerHandover::Due);
            let handover = sign(&mut owner, &org, Some(&held)).unwrap().unwrap();
            assert_eq!(handover.entry().fingerprint(), next);
            org.take(&handover, &held);
            let renewed = handover.recovery_key().cloned().unwrap();
            held = PublishedOrgRecoveryKey::Signed(renewed);
            let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
            assert_eq!(
                (view.replaced_owner, view.owner_compared),
                (Some(replaced), true)
            );
        }
        assert_eq!(sign(&mut owner, &org, Some(&held)), Ok(None));
        assert_eq!(retained(&owner), None);
    }

    #[test]
    fn a_signed_handover_survives_a_restart_and_later_key_changes_while_it_still_fits() {
        let key = FixedKey::fixed();
        let (fixture, mut owner, recovery_key, mut org) = owner(&key);
        let held = org.signed(1);
        org.receive(&mut owner, None, Some(held.clone())).unwrap();
        rotate(&mut owner, &key, &recovery_key);
        let second = own_fingerprint(&owner);
        org.receive(&mut owner, None, Some(held.clone())).unwrap();
        let signed = sign(&mut owner, &org, Some(&held)).unwrap().unwrap();
        rotate(&mut owner, &key, &recovery_key);
        drop(owner);
        let mut owner = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
        let settled = |last| OwnerHandover::Signed {
            recovery_key: Some(org.ork.public().fingerprint()),
            last,
        };
        assert_eq!(view.handover, settled(false));
        let PublishedOrgRecoveryKey::Signed(statement) = held.clone() else {
            unreachable!()
        };
        for carried in [Some(OrgRecoveryKey::generate(ORG).unwrap()), None] {
            let carried = carried.as_ref().map(OrgRecoveryKey::public);
            assert_eq!(
                owner.sign_org_handover(&org.roster, &org.policy, Some(&statement), carried),
                Ok(Some(signed.clone()))
            );
        }
        org.take(&signed, &held);
        let renewed = signed
            .recovery_key()
            .cloned()
            .map(PublishedOrgRecoveryKey::Signed);
        let view = org.receive(&mut owner, None, renewed.clone()).unwrap();
        assert_eq!(view.handover, OwnerHandover::Due);
        assert!(view.policy_confirmed);
        assert_eq!(pins(&owner)[0].handover, None);
        let next = sign(&mut owner, &org, renewed.as_ref()).unwrap().unwrap();
        assert_eq!(next.entry().previous(), Some(second));
        assert_eq!(next.entry().fingerprint(), own_fingerprint(&owner));
    }

    #[test]
    fn a_signed_handover_that_no_longer_fits_is_signed_again_to_the_same_key() {
        let key = FixedKey::fixed();
        for later_change in [false, true] {
            let (_fixture, mut owner, recovery_key, mut org) = owner(&key);
            let held = org.signed(1);
            org.receive(&mut owner, None, Some(held.clone())).unwrap();
            rotate(&mut owner, &key, &recovery_key);
            let second = own_fingerprint(&owner);
            let first = sign(&mut owner, &org, Some(&held)).unwrap().unwrap();
            org.policy = org.next_policy();
            if later_change {
                rotate(&mut owner, &key, &recovery_key);
            }
            let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
            assert!(!view.policy_confirmed);
            assert_eq!(
                view.handover,
                OwnerHandover::Signed {
                    recovery_key: Some(org.ork.public().fingerprint()),
                    last: !later_change,
                }
            );
            let PublishedOrgRecoveryKey::Signed(statement) = &held else {
                unreachable!()
            };
            let again = owner
                .sign_org_handover(&org.roster, &org.policy, Some(statement), None)
                .unwrap()
                .unwrap();
            assert_eq!(again.entry().fingerprint(), second);
            assert_eq!(again.recovery_key(), first.recovery_key());
            assert!(again.policy().seq() > first.policy().seq());
            assert_eq!(sign(&mut owner, &org, Some(&held)), Ok(Some(again)));

            let newer = org.signed(2);
            let view = org.receive(&mut owner, None, Some(newer.clone())).unwrap();
            assert_eq!(view.handover, OwnerHandover::Due);
            assert!(view.policy_confirmed);
            let last = sign(&mut owner, &org, Some(&newer)).unwrap().unwrap();
            assert_eq!(last.entry().fingerprint(), second);
            assert_eq!(last.recovery_key().unwrap().seq(), 3);
        }
    }

    #[test]
    fn a_signed_handover_without_the_recovery_key_never_gets_it_back() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, org) = owner(&key);
        let held = org.signed(1);
        org.receive(&mut owner, None, Some(held.clone())).unwrap();
        rotate(&mut owner, &key, &recovery_key);
        let PublishedOrgRecoveryKey::Signed(statement) = &held else {
            unreachable!()
        };
        let removed = owner
            .sign_org_handover(&org.roster, &org.policy, Some(statement), None)
            .unwrap();
        assert_eq!(removed.as_ref().unwrap().recovery_key(), None);
        let view = org.receive(&mut owner, None, Some(held.clone())).unwrap();
        assert_eq!(
            view.handover,
            OwnerHandover::Signed {
                recovery_key: None,
                last: true,
            }
        );
        assert_eq!(sign(&mut owner, &org, Some(&held)), Ok(removed));
    }

    #[test]
    fn a_policy_this_device_did_not_confirm_stays_unconfirmed_until_it_is_signed() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, mut org) = owner(&key);
        for _ in 0..2 {
            let view = org.receive(&mut owner, None, None).unwrap();
            assert!(!view.policy_confirmed);
        }
        rotate(&mut owner, &key, &recovery_key);
        org.receive(&mut owner, None, None).unwrap();
        sign(&mut owner, &org, None).unwrap().unwrap();
        assert!(
            org.receive(&mut owner, None, None)
                .unwrap()
                .policy_confirmed
        );
        org.policy = org.next_policy();
        for _ in 0..2 {
            let view = org.receive(&mut owner, None, None).unwrap();
            assert!(!view.policy_confirmed);
        }
        let (_other, mut reader) = member(&key);
        let view = org.receive(&mut reader, Some(org.fingerprint()), None);
        assert!(view.unwrap().policy_confirmed);
    }

    #[test]
    fn a_new_owner_key_may_drop_the_recovery_key_and_start_again_at_the_first_version() {
        let key = FixedKey::fixed();
        let (_fixture, mut follower) = member(&key);
        let (_other, mut late) = member(&key);
        let mut org = Org::owned_by(1);
        let first = Some(org.fingerprint());
        for member in [&mut follower, &mut late] {
            org.receive(member, first, Some(org.signed(u64::MAX)))
                .unwrap();
            assert_eq!(org.receive(member, None, None), Err(KEY_ROLLBACK));
        }
        let PublishedOrgRecoveryKey::Signed(top) = org.signed(u64::MAX) else {
            unreachable!()
        };
        let next = IdentityKeys::generate().unwrap();
        let signers = (&org.keys, &next);
        let handover =
            OrgOwnerHandover::sign(&org.roster, &org.policy, Some(&top), None, signers).unwrap();
        org.take(&handover, &PublishedOrgRecoveryKey::Signed(top));
        org.keys = next;
        let view = org.receive(&mut follower, None, None).unwrap();
        assert_eq!(view.recovery_key, OrgRecoveryKeyTrust::Missing);
        for member in [&mut follower, &mut late] {
            let view = org.receive(member, None, Some(org.signed(1))).unwrap();
            assert!(matches!(
                view.recovery_key,
                OrgRecoveryKeyTrust::Verified { seq: 1, .. }
            ));
            assert_eq!(org.receive(member, None, None), Err(KEY_ROLLBACK));
        }
    }

    #[test]
    fn replaced_keys_stay_while_the_organization_list_is_unknown_but_not_without_bound() {
        let key = FixedKey::fixed();
        let (fixture, mut owner, recovery_key, org) = owner(&key);
        owner.keep_replaced_keys(true).unwrap();
        rotate(&mut owner, &key, &recovery_key);
        rotate(&mut owner, &key, &recovery_key);
        drop(owner);
        let mut owner = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert!(owner.held_identity(org.fingerprint()).unwrap().is_some());
        org.receive(&mut owner, None, Some(org.signed(1))).unwrap();
        owner.keep_replaced_keys(false).unwrap();
        assert!(owner.held_identity(org.fingerprint()).unwrap().is_some());
        owner.keep_replaced_keys(true).unwrap();
        let mut newest = org.fingerprint();
        for _ in 0..MAX_RETAINED_KEYS {
            newest = own_fingerprint(&owner);
            rotate(&mut owner, &key, &recovery_key);
        }
        for kept in [org.fingerprint(), newest] {
            assert!(owner.held_identity(kept).unwrap().is_some());
        }
        assert!(retained(&owner).unwrap() <= MAX_RETAINED_LEN);
    }

    #[test]
    fn keys_kept_for_an_unknown_list_go_away_once_it_shows_no_organization() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, _) = owner(&key);
        owner.keep_replaced_keys(true).unwrap();
        rotate(&mut owner, &key, &recovery_key);
        assert!(retained(&owner).is_some());
        owner.keep_replaced_keys(false).unwrap();
        assert_eq!(retained(&owner), None);
        assert_eq!(db::slot(&owner.connection, ORG_PINS_SLOT), Ok(None));
    }

    #[test]
    fn a_lost_owner_key_signs_nothing_and_a_stranger_in_my_account_is_refused() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, org) = owner(&key);
        rotate(&mut owner, &key, &recovery_key);
        let held = org.signed(1);
        assert_eq!(
            sign(&mut owner, &org, Some(&held)),
            Err(OrgTrustError::OwnerKeyMissing)
        );
        for given in [None, Some(org.fingerprint())] {
            assert_eq!(
                org.receive(&mut owner, given, Some(held.clone())),
                Err(OrgTrustError::OwnerKeyMissing)
            );
        }
        assert!(pins(&owner).is_empty());
    }

    #[test]
    fn a_handover_to_a_stranger_in_my_account_is_refused_on_my_own_device() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner) = member(&key);
        let mut org = Org::owned_with(owner.own_account(), owner.identity_keys().unwrap());
        org.receive(&mut owner, None, Some(org.signed(1))).unwrap();
        let before = pins(&owner);
        org.hand_over(1);
        assert_eq!(
            org.receive(&mut owner, None, Some(org.signed(2))),
            Err(OrgTrustError::OwnerKeyMissing)
        );
        assert_eq!(pins(&owner), before);
    }

    #[test]
    fn pins_are_bounded_and_refuse_a_damaged_slot() {
        let org = Org::owned_by(1);
        let next = IdentityKeys::generate().unwrap();
        let signers = (&org.keys, &next);
        let ork = Some(org.ork.public());
        let handover =
            OrgOwnerHandover::sign(&org.roster, &org.policy, None, ork, signers).unwrap();
        let restart = OrgOwnerRestart::sign(&org.roster, &org.policy, ork, &next).unwrap();
        let pin = |org: u8| OrgPin {
            org: OrgId([org; ID_LEN]),
            owner_fp: Fingerprint([org; FINGERPRINT_LEN]),
            followed: org.is_multiple_of(3),
            policy: (1, [org; KEY_LEN]),
            forgotten: org.is_multiple_of(7),
            unconfirmed: org.is_multiple_of(5),
            recovery_key: org.is_multiple_of(2).then_some((2, [org; KEY_LEN])),
            handover: Some(handover.clone()),
            restart: Some(restart.clone()),
        };
        let saved = |pins: Vec<OrgPin>, unlisted| OrgPins { pins, unlisted };
        let full = saved((0..MAX_ORG_PINS as u8).map(pin).collect(), true);
        let encoded = encode_pins(&full);
        assert!(encoded.len() <= MAX_PINS_LEN);
        assert_eq!(decode_pins(&encoded), Ok(full));
        assert_eq!(
            decode_pins(&encode_pins(&saved(Vec::new(), true))),
            Ok(saved(Vec::new(), true))
        );
        let over: Vec<_> = (0..=MAX_ORG_PINS as u8).map(pin).collect();
        for refused in [Vec::new(), over, vec![pin(2), pin(1)], vec![pin(1), pin(1)]] {
            assert_eq!(
                decode_pins(&encode_pins(&saved(refused, false))),
                Err(VaultError::Tampered)
            );
        }

        let key = FixedKey::fixed();
        let (_fixture, mut member) = member(&key);
        member
            .apply(vec![Change::Slot(ORG_PINS_SLOT, encoded)])
            .unwrap();
        let org = Org::owned_by(1);
        let known = usize::from(ORG.0[0]);
        assert_eq!(pins(&member)[known].org, ORG);
        member
            .apply(vec![Change::Slot(
                ORG_PINS_SLOT,
                encode_pins(&saved((64..128).map(pin).collect(), false)),
            )])
            .unwrap();
        assert_eq!(
            org.receive(&mut member, Some(org.fingerprint()), None),
            Err(OrgTrustError::Store(VaultError::TooLarge))
        );
    }
    impl Org {
        fn restart(&mut self, key: Option<&OrgRecoveryPublic>) -> Fingerprint {
            let next = IdentityKeys::generate().unwrap();
            let restart = OrgOwnerRestart::sign(&self.roster, &self.policy, key, &next).unwrap();
            self.follow_restart(&restart, key);
            self.keys = next;
            self.fingerprint()
        }

        fn follow_restart(&mut self, restart: &OrgOwnerRestart, key: Option<&OrgRecoveryPublic>) {
            self.roster = self.roster.restart(&self.policy, key, restart).unwrap();
            self.entry = restart.entry().clone();
            self.policy = restart.policy().clone();
        }

        fn hand_over_without_key(&mut self) {
            let next = IdentityKeys::generate().unwrap();
            let signers = (&self.keys, &next);
            let handover =
                OrgOwnerHandover::sign(&self.roster, &self.policy, None, None, signers).unwrap();
            self.roster = self
                .roster
                .hand_over(&self.policy, None, &handover)
                .unwrap();
            self.entry = handover.entry().clone();
            self.policy = handover.policy().clone();
            self.keys = next;
        }

        fn confirm(
            &self,
            member: &mut VaultStore,
            owner_fp: Fingerprint,
            policy: Hash,
            key: Option<PublishedOrgRecoveryKey>,
        ) -> Result<OrgView, OrgTrustError> {
            let confirmed = (owner_fp, policy);
            member.confirm_org_owner(ORG, confirmed, &self.roster, self.policy.clone(), key)
        }

        fn asks(&self, trusted: Fingerprint) -> Result<OrgView, OrgTrustError> {
            Err(OrgTrustError::OwnerRestarted(RestartedOwner {
                trusted,
                newest: self.fingerprint(),
                policy: (self.policy.seq(), self.policy.hash()),
                rules: self.policy.rules(),
            }))
        }

        fn sign_restart(
            &self,
            owner: &mut VaultStore,
            key: Option<&OrgRecoveryPublic>,
            confirmed: Option<Hash>,
        ) -> Result<OwnerRestart, OrgTrustError> {
            owner.sign_org_restart(ORG, &self.roster, &self.policy, key, confirmed)
        }

        fn restarted_by(
            &self,
            owner: &mut VaultStore,
            key: Option<&OrgRecoveryPublic>,
        ) -> OrgOwnerRestart {
            let confirmed = Some(self.policy.hash());
            let Ok(OwnerRestart::Signed(restart)) = self.sign_restart(owner, key, confirmed) else {
                panic!("the restart was not signed");
            };
            *restart
        }
    }

    fn known_member(key: &FixedKey, org: &Org) -> (Fixture, VaultStore) {
        let (fixture, mut member) = member(key);
        org.receive(&mut member, Some(org.fingerprint()), Some(org.signed(1)))
            .unwrap();
        (fixture, member)
    }

    #[test]
    fn a_restart_changes_nothing_for_a_member_until_they_confirm_the_newest_key_and_rules() {
        let key = FixedKey::fixed();
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let (_fixture, mut member) = known_member(&key, &org);
        let before = pins(&member);
        let (roster, policy, held) = (org.roster.clone(), org.policy.clone(), org.signed(1));
        let new = org.restart(Some(&org.ork.public().clone()));
        for given in [None, Some(first), Some(new)] {
            assert_eq!(org.receive(&mut member, given, None), org.asks(first));
        }
        let stranger = Org::owned_by(1).fingerprint();
        let hash = org.policy.hash();
        assert_eq!(
            org.receive(&mut member, Some(stranger), None),
            Err(OrgTrustError::OwnerMismatch)
        );
        for wrong in [first, stranger] {
            assert_eq!(
                org.confirm(&mut member, wrong, hash, None),
                Err(OrgTrustError::OwnerMismatch)
            );
        }
        for other in [policy.hash(), [0; KEY_LEN]] {
            assert_eq!(org.confirm(&mut member, new, other, None), org.asks(first));
        }
        assert_eq!(pins(&member), before);
        let unchanged = member.receive_org(ORG, None, &roster, policy, Some(held));
        assert_eq!(unchanged.unwrap().replaced_owner, None);
        assert_eq!(pins(&member), before);

        let view = org.confirm(&mut member, new, hash, None).unwrap();
        assert_eq!(view.replaced_owner, Some(first));
        assert!(view.owner_compared);
        assert_eq!(view.recovery_key, OrgRecoveryKeyTrust::Missing);
        let after = pins(&member);
        assert_eq!((after[0].owner_fp, after[0].followed), (new, false));
        assert_eq!(after[0].recovery_key, None);
        let view = org.receive(&mut member, None, None).unwrap();
        assert_eq!((view.replaced_owner, view.owner_compared), (None, true));
        assert_eq!(
            org.receive(&mut member, Some(first), None),
            Err(OrgTrustError::OwnerMismatch)
        );
        assert_eq!(pins(&member), after);
    }

    #[test]
    fn a_member_who_confirmed_never_goes_back_to_the_old_or_a_competing_owner() {
        let key = FixedKey::fixed();
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let (_fixture, mut member) = known_member(&key, &org);
        let (roster, policy, held) = (org.roster.clone(), org.policy.clone(), org.signed(1));
        let thief = IdentityKeys::generate().unwrap();
        let stolen =
            OrgOwnerHandover::sign(&roster, &policy, None, None, (&org.keys, &thief)).unwrap();
        let competing = OrgOwnerRestart::sign(&roster, &policy, None, &thief).unwrap();
        let new = org.restart(None);
        org.confirm(&mut member, new, org.policy.hash(), None)
            .unwrap();
        let confirmed = pins(&member);
        let refused = Err(OrgTrustError::OwnerMismatch);
        for given in [None, Some(first), Some(new)] {
            let back = member.receive_org(ORG, given, &roster, policy.clone(), Some(held.clone()));
            assert_eq!(back, refused);
        }
        let forks = [
            (roster.hand_over(&policy, None, &stolen), stolen.policy()),
            (
                roster.restart(&policy, None, &competing),
                competing.policy(),
            ),
        ];
        for (fork, policy) in forks {
            let fork = fork.unwrap();
            let newest = fork.owner_key().fingerprint();
            for given in [None, Some(newest)] {
                let forked = member.receive_org(ORG, given, &fork, policy.clone(), None);
                assert_eq!(forked, refused);
            }
            let typed = (newest, policy.hash());
            let forked = member.confirm_org_owner(ORG, typed, &fork, policy.clone(), None);
            assert_eq!(forked, refused);
        }
        assert_eq!(pins(&member), confirmed);
    }

    #[test]
    fn a_confirmation_keeps_the_policy_floor_and_starts_the_recovery_key_again() {
        let key = FixedKey::fixed();
        let mut org = Org::owned_by(1);
        let (_fixture, mut member) = member(&key);
        let older = org.policy.clone();
        org.policy = org.next_policy();
        org.policy = org.next_policy();
        org.receive(&mut member, Some(org.fingerprint()), Some(org.signed(7)))
            .unwrap();
        let before = pins(&member);
        org.policy = older;
        let new = org.restart(Some(&org.ork.public().clone()));
        for version in [2, 3] {
            assert_eq!(org.policy.seq(), version);
            assert_eq!(org.receive(&mut member, None, None), Err(POLICY_ROLLBACK));
            assert_eq!(
                org.confirm(&mut member, new, org.policy.hash(), None),
                Err(POLICY_ROLLBACK)
            );
            org.policy = org.next_policy();
        }
        assert_eq!(pins(&member), before);
        let hash = org.policy.hash();
        assert_eq!(
            org.confirm(&mut member, new, hash, Some(org.signed(1))),
            Err(OrgTrustError::Unverified("organization recovery key"))
        );
        let fresh = OrgRecoveryKey::generate(ORG).unwrap();
        let signed = Some(org.signing(fresh.public(), 1));
        let view = org.confirm(&mut member, new, hash, signed).unwrap();
        assert!(matches!(
            view.recovery_key,
            OrgRecoveryKeyTrust::Verified { seq: 1, .. }
        ));
        assert_eq!(org.receive(&mut member, None, None), Err(KEY_ROLLBACK));
    }

    #[test]
    fn a_new_device_needs_the_newest_fingerprint_and_then_follows_handovers() {
        let key = FixedKey::fixed();
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let second = org.restart(None);
        let (_fixture, mut member) = member(&key);
        assert_eq!(
            org.receive(&mut member, None, None),
            Err(OrgTrustError::OwnerUnknown)
        );
        assert_eq!(org.receive(&mut member, Some(first), None), org.asks(first));
        assert!(pins(&member).is_empty());
        let view = org.receive(&mut member, Some(second), None).unwrap();
        assert!(view.first_seen && view.owner_compared);

        org.hand_over_without_key();
        let third = org.fingerprint();
        let hash = org.policy.hash();
        assert_eq!(
            org.confirm(&mut member, second, hash, None),
            Err(OrgTrustError::OwnerMismatch)
        );
        let view = org.receive(&mut member, None, None).unwrap();
        assert_eq!(view.replaced_owner, Some(second));
        assert!(!view.owner_compared);
        let view = org.confirm(&mut member, third, hash, None).unwrap();
        assert!(view.owner_compared);
        org.restart(None);
        assert_eq!(org.receive(&mut member, None, None), org.asks(third));
    }

    #[test]
    fn an_owner_restarts_only_without_the_old_key_and_only_after_seeing_the_rules() {
        let key = FixedKey::fixed();
        let (_fixture, mut holder, recovery_key, org) = owner(&key);
        let ork = org.ork.public();
        let confirmed = Some(org.policy.hash());
        org.receive(&mut holder, None, Some(org.signed(1))).unwrap();
        for _ in 0..2 {
            assert_eq!(
                org.sign_restart(&mut holder, Some(ork), confirmed),
                Ok(OwnerRestart::KeyHeld)
            );
            rotate(&mut holder, &key, &recovery_key);
        }
        let (_other, mut stranger) = member(&key);
        assert_eq!(
            org.sign_restart(&mut stranger, Some(ork), confirmed),
            Err(OrgTrustError::OwnerMismatch)
        );

        let (fixture, mut owner, recovery_key, mut org) = owner(&key);
        rotate(&mut owner, &key, &recovery_key);
        let (roster, policy) = (org.roster.clone(), org.policy.clone());
        let elsewhere = OrgId([9; ID_LEN]);
        assert_eq!(
            owner.sign_org_restart(elsewhere, &roster, &policy, None, Some(policy.hash())),
            Err(OrgTrustError::OwnerMismatch)
        );
        let ork = org.ork.public().clone();
        for confirmed in [None, Some([0; KEY_LEN])] {
            assert_eq!(
                org.sign_restart(&mut owner, Some(&ork), confirmed),
                Ok(OwnerRestart::Unconfirmed { known_key: true })
            );
        }
        assert!(pins(&owner).is_empty());
        let restart = org.restarted_by(&mut owner, Some(&ork));
        assert_eq!(restart.entry().fingerprint(), own_fingerprint(&owner));
        drop(owner);
        let mut owner = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(
            org.sign_restart(&mut owner, Some(&ork), None),
            Ok(OwnerRestart::Signed(Box::new(restart.clone())))
        );
        org.follow_restart(&restart, Some(&ork));
        let view = org.receive(&mut owner, None, None).unwrap();
        assert!(view.policy_confirmed && view.owner_compared);
        assert_eq!(view.handover, OwnerHandover::Current);
        assert_eq!(pins(&owner)[0].restart, None);
    }

    #[test]
    fn a_signed_restart_is_finished_first_and_the_next_key_change_is_handed_over() {
        let key = FixedKey::fixed();
        for changed in [false, true] {
            let (fixture, mut owner, recovery_key, mut org) = owner(&key);
            rotate(&mut owner, &key, &recovery_key);
            let second = own_fingerprint(&owner);
            let first = org.restarted_by(&mut owner, None);
            rotate(&mut owner, &key, &recovery_key);
            rotate(&mut owner, &key, &recovery_key);
            drop(owner);
            let mut owner = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
            if changed {
                org.policy = org.next_policy();
                assert_eq!(
                    org.sign_restart(&mut owner, None, None),
                    Ok(OwnerRestart::Unconfirmed { known_key: true })
                );
            }
            let restart = org.restarted_by(&mut owner, None);
            assert_eq!(restart == first, !changed);
            assert_eq!(restart.entry().fingerprint(), second);
            org.follow_restart(&restart, None);
            let view = org.receive(&mut owner, None, None).unwrap();
            assert_eq!(view.handover, OwnerHandover::Due);
            assert!(view.policy_confirmed);
            let handover = sign(&mut owner, &org, None).unwrap().unwrap();
            assert_eq!(handover.entry().previous(), Some(second));
        }
    }

    #[test]
    fn a_restart_from_a_key_that_was_never_mine_still_keeps_its_own_key() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, _) = owner(&key);
        let foreign = Org::owned_with(owner.own_account(), IdentityKeys::generate().unwrap());
        assert_eq!(
            foreign.sign_restart(&mut owner, None, None),
            Ok(OwnerRestart::Unconfirmed { known_key: false })
        );
        let promised = own_fingerprint(&owner);
        let restart = foreign.restarted_by(&mut owner, None);
        rotate(&mut owner, &key, &recovery_key);
        assert!(owner.held_identity(promised).unwrap().is_some());
        assert_eq!(foreign.restarted_by(&mut owner, None), restart);
    }

    #[test]
    fn an_owner_device_refuses_to_restart_from_a_rolled_back_or_foreign_state() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, recovery_key, mut org) = owner(&key);
        let older = org.policy.clone();
        org.policy = org.next_policy();
        rotate(&mut owner, &key, &recovery_key);
        org.restarted_by(&mut owner, None);
        org.policy = older;
        assert_eq!(
            org.sign_restart(&mut owner, None, Some(org.policy.hash())),
            Err(POLICY_ROLLBACK)
        );
        let foreign = Org::owned_with(owner.own_account(), IdentityKeys::generate().unwrap());
        assert_eq!(
            foreign.sign_restart(&mut owner, None, Some(foreign.policy.hash())),
            Err(OrgTrustError::OwnerMismatch)
        );
        assert_eq!(
            owner.sign_org_restart(ORG, &org.roster, &foreign.policy, None, None),
            Err(OrgTrustError::Unverified("organization policy"))
        );
    }

    #[test]
    fn an_owner_device_never_accepts_a_restart_to_a_key_it_does_not_hold() {
        let key = FixedKey::fixed();
        let (_fixture, mut owner, _, mut org) = owner(&key);
        org.receive(&mut owner, None, Some(org.signed(1))).unwrap();
        let before = pins(&owner);
        let new = org.restart(None);
        for refused in [
            org.receive(&mut owner, Some(new), None),
            org.confirm(&mut owner, new, org.policy.hash(), None),
        ] {
            assert_eq!(refused, Err(OrgTrustError::OwnerKeyMissing));
        }
        assert_eq!(pins(&owner), before);
    }

    #[test]
    fn a_confirmed_policy_hash_always_binds_even_without_a_restart_to_confirm() {
        let key = FixedKey::fixed();
        let mut org = Org::owned_by(1);
        let first = org.fingerprint();
        let changed = |org: &Org| {
            Err(OrgTrustError::PolicyNotConfirmed {
                policy: (org.policy.seq(), org.policy.hash()),
                rules: org.policy.rules(),
            })
        };
        let new = org.restart(None);
        let shown = org.policy.hash();
        let (_fixture, mut new_device) = member(&key);
        assert_eq!(
            org.receive(&mut new_device, Some(first), None),
            org.asks(first)
        );
        org.policy = org.next_policy();
        assert_eq!(
            org.confirm(&mut new_device, new, shown, None),
            changed(&org)
        );
        assert!(pins(&new_device).is_empty());
        org.confirm(&mut new_device, new, org.policy.hash(), None)
            .unwrap();
        let confirmed = pins(&new_device);
        org.policy = org.next_policy();
        assert_eq!(
            org.confirm(&mut new_device, new, shown, None),
            changed(&org)
        );
        assert_eq!(pins(&new_device), confirmed);

        let (_own_fixture, mut owner, _, org) = owner(&key);
        assert_eq!(
            org.confirm(&mut owner, org.fingerprint(), shown, None),
            changed(&org)
        );
        assert!(pins(&owner).is_empty());
    }
}
