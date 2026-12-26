use obsidian_keys::{Fingerprint, KeyError, OrgId, OrgPolicy, OrgRoster, PublishedOrgRecoveryKey};
use obsidian_vault::{OrgTrustError, OrgView, VaultError, VaultStore};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedOrg {
    pub roster: OrgRoster,
    pub policy: OrgPolicy,
    pub recovery_key: Option<PublishedOrgRecoveryKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandOver {
    Current,
    Done(Box<OrgView>),
    ConfirmRecoveryKey(Fingerprint),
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
    ) -> Result<(), SessionError> {
        for org in self.owned_orgs(client, store)?.unwrap_or_default() {
            match self.check_org(client, store, org, None) {
                Err(OrgError::Session(error)) => return Err(error),
                Err(OrgError::Trust(OrgTrustError::Store(error)))
                    if error != VaultError::TooLarge =>
                {
                    return Err(error.into());
                }
                Ok(_) | Err(OrgError::Unreadable(_) | OrgError::Trust(_)) => {}
            }
        }
        Ok(())
    }

    pub fn hand_over_org(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        org: OrgId,
        confirmed_recovery_key: Option<Fingerprint>,
    ) -> Result<HandOver, OrgError> {
        let gone = || SessionError::Refused {
            status: 404,
            code: None,
        };
        let (published, _) = self.check_org(client, store, org, None)?.ok_or_else(gone)?;
        let Some(handover) = store.sign_org_handover(
            &published.roster,
            &published.policy,
            published.recovery_key.as_ref(),
        )?
        else {
            return Ok(HandOver::Current);
        };
        if let Some(statement) = handover.recovery_key() {
            let fingerprint = statement.key().fingerprint();
            if confirmed_recovery_key != Some(fingerprint) {
                return Ok(HandOver::ConfirmRecoveryKey(fingerprint));
            }
        }
        let request = hand_over_request(client, store, org, &handover, stamp()?)
            .map_err(SessionError::from)?;
        self.expect_ok(HttpRequest::from_client(&request))?;
        let (_, view) = self.check_org(client, store, org, None)?.ok_or_else(gone)?;
        Ok(HandOver::Done(Box::new(view)))
    }
}
