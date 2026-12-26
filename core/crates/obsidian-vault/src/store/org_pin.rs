use obsidian_crypto::KEY_LEN;
use obsidian_keys::{
    FINGERPRINT_LEN, Fingerprint, OrgId, OrgPolicy, OrgRecoveryPublic, OrgRoster,
    PublishedOrgRecoveryKey, VerifiedRoster,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::{Change, ORG_PINS_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode};
use crate::registry::Hash;
use crate::{ID_LEN, VaultError};

pub const MAX_ORG_PINS: usize = 64;
const MAX_PINS_LEN: usize = 32 * 1024;
const PINS_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OrgTrustError {
    #[error("the organization owner's fingerprint is not known on this device")]
    OwnerUnknown,
    #[error("the organization owner's keys do not match the fingerprint")]
    OwnerMismatch,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgView {
    pub roster: VerifiedRoster,
    pub policy: OrgPolicy,
    pub recovery_key: OrgRecoveryKeyTrust,
    pub first_seen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrgPin {
    org: OrgId,
    owner_fp: Fingerprint,
    policy: (u64, Hash),
    recovery_key: Option<(u64, Hash)>,
}

impl VaultStore {
    pub fn receive_org(
        &mut self,
        org: OrgId,
        owner_fp: Option<Fingerprint>,
        roster: &OrgRoster,
        policy: OrgPolicy,
        recovery_key: Option<PublishedOrgRecoveryKey>,
    ) -> Result<OrgView, OrgTrustError> {
        let mut pins = read_pins(&self.connection)?;
        let known = pins.iter().position(|pin| pin.org == org);
        let pinned = known.map(|index| pins[index].clone());
        let expected = match (&pinned, owner_fp) {
            (Some(pin), Some(given)) if pin.owner_fp != given => {
                return Err(OrgTrustError::OwnerMismatch);
            }
            (Some(pin), _) => pin.owner_fp,
            (None, Some(given)) => given,
            (None, None) => return Err(OrgTrustError::OwnerUnknown),
        };
        let roster = roster
            .verify_out_of_band(org, &expected)
            .map_err(|_| OrgTrustError::OwnerMismatch)?;
        policy
            .verify(&roster)
            .map_err(|_| OrgTrustError::Unverified("organization policy"))?;
        let policy_head = (policy.seq(), policy.hash());
        advance(
            pinned.as_ref().map(|pin| pin.policy),
            Some(policy_head),
            "organization policy",
        )?;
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
            pinned.as_ref().and_then(|pin| pin.recovery_key),
            key_head,
            "organization recovery key",
        )?;
        let first_seen = pinned
            .as_ref()
            .is_none_or(|pin| pin.recovery_key.is_none() && key_head.is_some());
        let next = OrgPin {
            org,
            owner_fp: expected,
            policy: policy_head,
            recovery_key: key_head,
        };
        if pinned.as_ref() != Some(&next) {
            match known {
                Some(index) => pins[index] = next,
                None if pins.len() >= MAX_ORG_PINS => return Err(VaultError::TooLarge.into()),
                None => pins.push(next),
            }
            pins.sort_by_key(|pin| pin.org);
            self.apply(vec![Change::Slot(ORG_PINS_SLOT, encode_pins(&pins))])?;
        }
        Ok(OrgView {
            roster,
            policy,
            recovery_key: trust,
            first_seen,
        })
    }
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

fn read_pins(connection: &Connection) -> Result<Vec<OrgPin>, VaultError> {
    match db::slot(connection, ORG_PINS_SLOT)? {
        Some(bytes) => decode_pins(&bytes),
        None => Ok(Vec::new()),
    }
}

fn encode_pins(pins: &[OrgPin]) -> Vec<u8> {
    encode(&WirePins {
        v: PINS_VERSION,
        pins: pins
            .iter()
            .map(|pin| WirePin {
                org: ByteArray::new(pin.org.0),
                policy: WireHead::of(pin.policy),
                owner_fp: ByteArray::new(pin.owner_fp.0),
                recovery_key: pin.recovery_key.map(WireHead::of),
            })
            .collect(),
    })
}

fn decode_pins(bytes: &[u8]) -> Result<Vec<OrgPin>, VaultError> {
    let wire: WirePins = decode_canonical(bytes, MAX_PINS_LEN)?;
    if wire.v != PINS_VERSION
        || wire.pins.is_empty()
        || wire.pins.len() > MAX_ORG_PINS
        || wire
            .pins
            .windows(2)
            .any(|pair| pair[0].org.as_slice() >= pair[1].org.as_slice())
    {
        return Err(VaultError::Tampered);
    }
    Ok(wire
        .pins
        .into_iter()
        .map(|pin| OrgPin {
            org: OrgId(pin.org.into_array()),
            owner_fp: Fingerprint(pin.owner_fp.into_array()),
            policy: pin.policy.head(),
            recovery_key: pin.recovery_key.map(WireHead::head),
        })
        .collect())
}

#[derive(Serialize, Deserialize)]
struct WirePins {
    v: u64,
    pins: Vec<WirePin>,
}

#[derive(Serialize, Deserialize)]
struct WirePin {
    org: ByteArray<ID_LEN>,
    policy: WireHead,
    owner_fp: ByteArray<FINGERPRINT_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_key: Option<WireHead>,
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
    use obsidian_keys::{
        DirectoryEntry, IdentityKeys, OrgRecoveryKey, OrgRecoveryKeyStatement, PolicyRules,
    };

    use super::*;
    use crate::store::tests::{FixedKey, Fixture, fixture};
    use crate::store::{Protection, Unlock};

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
            let keys = IdentityKeys::generate().unwrap();
            let entry = DirectoryEntry::first(AccountId([account; ID_LEN]), &keys);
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
        read_pins(&member.connection).unwrap()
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
    fn pins_are_bounded_and_refuse_a_damaged_slot() {
        let pin = |org: u8| OrgPin {
            org: OrgId([org; ID_LEN]),
            owner_fp: Fingerprint([org; FINGERPRINT_LEN]),
            policy: (1, [org; KEY_LEN]),
            recovery_key: org.is_multiple_of(2).then_some((2, [org; KEY_LEN])),
        };
        let full: Vec<_> = (0..MAX_ORG_PINS as u8).map(pin).collect();
        let encoded = encode_pins(&full);
        assert!(encoded.len() <= MAX_PINS_LEN);
        assert_eq!(decode_pins(&encoded), Ok(full.clone()));
        let over: Vec<_> = (0..=MAX_ORG_PINS as u8).map(pin).collect();
        for refused in [Vec::new(), over, vec![pin(2), pin(1)], vec![pin(1), pin(1)]] {
            assert_eq!(
                decode_pins(&encode_pins(&refused)),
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
                encode_pins(&(64..128).map(pin).collect::<Vec<_>>()),
            )])
            .unwrap();
        assert_eq!(
            org.receive(&mut member, Some(org.fingerprint()), None),
            Err(OrgTrustError::Store(VaultError::TooLarge))
        );
    }
}
