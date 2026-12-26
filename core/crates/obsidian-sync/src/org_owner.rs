use obsidian_crypto::KEY_LEN;
use obsidian_keys::{
    Fingerprint, KeyError, OrgId, OrgPolicy, OrgRecoveryKeyStatement, OrgRecoveryPublic, OrgRoster,
    PolicyRules, PublishedOrgRecoveryKey, VerifiedRoster,
};
use obsidian_vault::{OrgTrustError, OrgView, OwnerHandover, OwnerRestart, VaultError, VaultStore};

use crate::org::{
    OrgList, hand_over_request, list_owned_request, policy_request, restart_owner_request,
    roster_request,
};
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
    #[error("the server cannot restart the owner of an organization")]
    RestartUnsupported,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartPreview {
    pub roster: VerifiedRoster,
    pub known_key: bool,
    pub policy: OrgPolicy,
    pub recovery_key: Option<Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartOwner {
    Current {
        owner: Fingerprint,
        restarted: bool,
    },
    HandOver {
        restarted: bool,
    },
    Confirm(Box<RestartPreview>),
    Done {
        view: Box<OrgView>,
        ended_key: Option<Fingerprint>,
    },
}

fn gone() -> SessionError {
    SessionError::Refused {
        status: 404,
        code: None,
    }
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
        self.read_checked(client, store, org, |store, published| {
            store.receive_org(
                org,
                owner_fp,
                &published.roster,
                published.policy.clone(),
                published.recovery_key.clone(),
            )
        })
    }

    pub fn confirm_org_owner(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        org: OrgId,
        owner_fp: Fingerprint,
        policy: [u8; KEY_LEN],
    ) -> Result<Option<OrgView>, OrgError> {
        let checked = self.read_checked(client, store, org, |store, published| {
            store.confirm_org_owner(
                org,
                (owner_fp, policy),
                &published.roster,
                published.policy.clone(),
                published.recovery_key.clone(),
            )
        })?;
        Ok(checked.map(|(_, view)| view))
    }

    fn read_checked<R>(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        org: OrgId,
        check: impl Fn(&mut VaultStore, &PublishedOrg) -> Result<R, OrgTrustError>,
    ) -> Result<Option<(PublishedOrg, R)>, OrgError> {
        let mut reads = 1;
        loop {
            let Some(published) = self.read_org(client, store, org)? else {
                return Ok(None);
            };
            match check(store, &published) {
                Ok(checked) => return Ok(Some((published, checked))),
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

    pub fn restart_org_owner(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        org: OrgId,
        policy: Option<[u8; KEY_LEN]>,
    ) -> Result<RestartOwner, OrgError> {
        self.pull(client, store)?;
        let (published, step) = self
            .read_checked(client, store, org, |store, published| {
                store.sign_org_restart(
                    org,
                    &published.roster,
                    &published.policy,
                    published.key(),
                    policy,
                )
            })?
            .ok_or_else(gone)?;
        let recovery_key = published.key().map(OrgRecoveryPublic::fingerprint);
        let restart = match step {
            OwnerRestart::Signed(restart) => restart,
            OwnerRestart::KeyHeld => {
                let (stored, view) = self.check_org(client, store, org, None)?.ok_or_else(gone)?;
                let restarted = stored.roster.was_restarted();
                return Ok(match view.handover {
                    OwnerHandover::Current => RestartOwner::Current {
                        owner: view.roster.owner().fingerprint(),
                        restarted,
                    },
                    OwnerHandover::Due | OwnerHandover::Signed { .. } => {
                        RestartOwner::HandOver { restarted }
                    }
                });
            }
            OwnerRestart::Unconfirmed { known_key } => {
                let newest = published.roster.owner_key().fingerprint();
                return Ok(RestartOwner::Confirm(Box::new(RestartPreview {
                    roster: published.roster.verify_out_of_band(org, &newest)?,
                    known_key,
                    policy: published.policy,
                    recovery_key,
                })));
            }
        };
        let request = restart_owner_request(client, store, org, &restart, stamp()?)
            .map_err(SessionError::from)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        match response.status {
            200 => {}
            404 | 405 => return Err(OrgError::RestartUnsupported),
            _ => return Err(refused(&response).into()),
        }
        let (_, view) = self.check_org(client, store, org, None)?.ok_or_else(gone)?;
        let view = match view.handover {
            OwnerHandover::Current => view,
            OwnerHandover::Due | OwnerHandover::Signed { .. } => {
                match self.hand_over_org(client, store, org, &Confirmed::default())? {
                    HandOver::Done(done) => done.view,
                    HandOver::Current | HandOver::Confirm(_) => view,
                }
            }
        };
        Ok(RestartOwner::Done {
            view: Box::new(view),
            ended_key: recovery_key,
        })
    }
}
