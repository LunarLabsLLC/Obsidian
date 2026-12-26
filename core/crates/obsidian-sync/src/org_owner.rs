use obsidian_crypto::KEY_LEN;
use obsidian_keys::{
    Fingerprint, KeyError, OrgId, OrgPolicy, OrgRecoveryKeyStatement, OrgRecoveryPublic, OrgRoster,
    PolicyRules, PublishedOrgRecoveryKey,
};
use obsidian_vault::{OrgTrustError, OrgView, OwnerHandover, VaultError, VaultStore};

use crate::org::{OrgList, hand_over_request, list_owned_request, policy_request, roster_request};
use crate::org_recovery::key_request;
use crate::session::{HttpRequest, Session, SessionError, Transport, refused, stamp};
use crate::{Client, ClientRequest};

const MAX_ORG_READS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrgError {
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error("the server returned organization data this version cannot read: {0}")]
    Unreadable(#[from] KeyError),
    #[error(transparent)]
    Trust(#[from] OrgTrustError),
    #[error("this device already signed the handover with another choice of recovery key")]
    AlreadySigned(Option<Fingerprint>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedOrg {
    pub roster: OrgRoster,
    pub policy: OrgPolicy,
    pub recovery_key: Option<PublishedOrgRecoveryKey>,
}

impl PublishedOrg {
    fn key(&self) -> Option<&OrgRecoveryPublic> {
        self.recovery_key.as_ref().map(PublishedOrgRecoveryKey::key)
    }

    fn statement(&self) -> Option<&OrgRecoveryKeyStatement> {
        match &self.recovery_key {
            Some(PublishedOrgRecoveryKey::Signed(statement)) => Some(statement),
            Some(PublishedOrgRecoveryKey::Unsigned(_)) | None => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryKeyChoice {
    Keep(Fingerprint),
    Replace(Box<OrgRecoveryPublic>),
    Remove,
}

impl RecoveryKeyChoice {
    fn fingerprint(&self) -> Option<Fingerprint> {
        match self {
            Self::Keep(fingerprint) => Some(*fingerprint),
            Self::Replace(key) => Some(key.fingerprint()),
            Self::Remove => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmed {
    pub recovery_key: Option<RecoveryKeyChoice>,
    pub policy: Option<[u8; KEY_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unconfirmed {
    pub recovery_key: Option<Fingerprint>,
    pub policy: Option<([u8; KEY_LEN], PolicyRules)>,
}

impl Confirmed {
    fn missing(&self, published: &PublishedOrg, view: &OrgView) -> Option<Unconfirmed> {
        let recovery_key = published
            .key()
            .filter(|_| view.handover == OwnerHandover::Due)
            .map(OrgRecoveryPublic::fingerprint)
            .filter(|published| match &self.recovery_key {
                Some(RecoveryKeyChoice::Keep(confirmed)) => confirmed != published,
                Some(RecoveryKeyChoice::Replace(_) | RecoveryKeyChoice::Remove) => false,
                None => true,
            });
        let policy = published.policy.hash();
        let policy = (!view.policy_confirmed && self.policy != Some(policy))
            .then(|| (policy, published.policy.rules()));
        (recovery_key.is_some() || policy.is_some()).then_some(Unconfirmed {
            recovery_key,
            policy,
        })
    }

    fn carried<'a>(&'a self, published: &'a PublishedOrg) -> Option<&'a OrgRecoveryPublic> {
        match &self.recovery_key {
            Some(RecoveryKeyChoice::Replace(key)) => Some(key),
            Some(RecoveryKeyChoice::Remove) => None,
            Some(RecoveryKeyChoice::Keep(_)) | None => published.key(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOver {
    pub view: OrgView,
    pub dropped_keys: Vec<Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandOver {
    Current,
    Done(Box<HandedOver>),
    Confirm(Unconfirmed),
}

impl<T: Transport> Session<T> {
    pub fn owned_orgs(
        &mut self,
        client: &Client,
        store: &VaultStore,
    ) -> Result<Option<Vec<OrgId>>, SessionError> {
        let request = list_owned_request(client, store, stamp()?)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        match response.status {
            200 => Ok(Some(OrgList::from_cbor(&response.body)?.owned)),
            404 | 405 => Ok(None),
            _ => Err(refused(&response)),
        }
    }

    pub fn check_org(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        org: OrgId,
        owner_fp: Option<Fingerprint>,
    ) -> Result<Option<(PublishedOrg, OrgView)>, OrgError> {
        let mut reads = 1;
        loop {
            let Some(published) = self.read_org(client, store, org)? else {
                return Ok(None);
            };
            match store.receive_org(
                org,
                owner_fp,
                &published.roster,
                published.policy.clone(),
                published.recovery_key.clone(),
            ) {
                Ok(view) => return Ok(Some((published, view))),
                Err(OrgTrustError::Unverified(_)) if reads < MAX_ORG_READS => reads += 1,
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn read_org(
        &mut self,
        client: &Client,
        store: &VaultStore,
        org: OrgId,
    ) -> Result<Option<PublishedOrg>, OrgError> {
        let read = |request: Result<ClientRequest, _>| request.map_err(SessionError::from);
        let Some(roster) =
            self.read_optional(read(roster_request(client, store, org, stamp()?))?)?
        else {
            return Ok(None);
        };
        let policy = read(policy_request(client, store, org, stamp()?))?;
        let policy = self.expect_ok(HttpRequest::from_client(&policy))?;
        let recovery_key = self.read_optional(read(key_request(client, store, org, stamp()?))?)?;
        Ok(Some(PublishedOrg {
            roster: OrgRoster::from_cbor(&roster)?,
            policy: OrgPolicy::from_cbor(&policy)?,
            recovery_key: recovery_key
                .map(|key| PublishedOrgRecoveryKey::from_cbor(&key))
                .transpose()?,
        }))
    }

    fn read_optional(&mut self, request: ClientRequest) -> Result<Option<Vec<u8>>, SessionError> {
        let response = self.send(HttpRequest::from_client(&request))?;
        match response.status {
            200 => Ok(Some(response.body)),
            404 => Ok(None),
            _ => Err(refused(&response)),
        }
    }

    pub(crate) fn pin_owned_orgs(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
    ) -> Result<(), VaultError> {
        let owned = self.owned_orgs(client, store).ok().flatten();
        let mut unlisted = owned.is_none();
        for org in owned.unwrap_or_default() {
            unlisted |= !matches!(
                self.check_org(client, store, org, None),
                Ok(Some(_)) | Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing))
            );
        }
        store.keep_replaced_keys(unlisted)
    }

    pub fn hand_over_org(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        org: OrgId,
        confirmed: &Confirmed,
    ) -> Result<HandOver, OrgError> {
        let gone = || SessionError::Refused {
            status: 404,
            code: None,
        };
        let mut sent = None;
        let mut dropped_keys = Vec::new();
        loop {
            let (published, view) = self.check_org(client, store, org, None)?.ok_or_else(gone)?;
            if sent.is_some_and(|key| !published.roster.names_owner_key(key)) {
                return Err(OrgTrustError::Rollback("organization owner key").into());
            }
            if let OwnerHandover::Signed {
                recovery_key,
                last: true,
            } = view.handover
                && let Some(choice) = &confirmed.recovery_key
                && choice.fingerprint() != recovery_key
            {
                return Err(OrgError::AlreadySigned(recovery_key));
            }
            if view.handover != OwnerHandover::Current
                && let Some(missing) = confirmed.missing(&published, &view)
            {
                return Ok(HandOver::Confirm(missing));
            }
            let Some(handover) = store.sign_org_handover(
                &published.roster,
                &published.policy,
                published.statement(),
                confirmed.carried(&published),
            )?
            else {
                return Ok(match sent {
                    Some(_) => HandOver::Done(Box::new(HandedOver { view, dropped_keys })),
                    None => HandOver::Current,
                });
            };
            let request = hand_over_request(client, store, org, &handover, stamp()?)
                .map_err(SessionError::from)?;
            self.expect_ok(HttpRequest::from_client(&request))?;
            sent = Some(handover.entry().fingerprint());
            let carried = handover.recovery_key().map(OrgRecoveryKeyStatement::key);
            if let Some(key) = published.key()
                && carried != Some(key)
            {
                dropped_keys.push(key.fingerprint());
            }
        }
    }
}
