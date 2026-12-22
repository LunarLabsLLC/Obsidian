use obsidian_sync::Client;
use obsidian_sync::emergency::EmergencyGrantId;
use obsidian_sync::session::{Session as SyncSession, SessionError};

use super::sync::LinkedWire;
use super::*;

#[uniffi::export]
impl ObsidianStore {
    pub fn recovery_claims(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Vec<RecoveryClaimView>, ObsidianError> {
        self.with_released(|session| {
            let claims = self.ask_server(session, transport.as_ref(), |sync, client, store| {
                sync.recovery_claims(client, store)
            })?;
            session
                .listed_recoveries
                .extend(claims.iter().map(|claim| claim.claim));
            Ok(claims
                .iter()
                .map(|claim| RecoveryClaimView {
                    id: hex(&claim.claim),
                    started_at_unix_seconds: claim.started_at / 1000,
                    ready_at_unix_seconds: claim.ready_at / 1000,
                })
                .collect())
        })
    }

    pub fn cancel_recovery(
        &self,
        claim_id: String,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        let claim = id(&claim_id)?;
        self.with_released(|session| {
            if !session.listed_recoveries.contains(&claim) {
                return Err(ObsidianError::NotAllowed);
            }
            let listed = session.listed_recoveries.clone();
            self.ask_server(session, transport.as_ref(), |sync, client, store| {
                sync.cancel_recovery(client, store, &listed, claim)
            })
        })
    }

    pub fn emergency_requests(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Vec<EmergencyRequestView>, ObsidianError> {
        self.with_released(|session| {
            let requests =
                self.ask_server(session, transport.as_ref(), |sync, client, store| {
                    sync.emergency_requests(client, store)
                })?;
            Ok(requests
                .iter()
                .map(|request| EmergencyRequestView {
                    grant_id: hex(&request.grant.0),
                    requested_at_unix_seconds: request.requested_at,
                    release_at_unix_seconds: request.release_at,
                })
                .collect())
        })
    }

    pub fn deny_emergency_request(
        &self,
        grant_id: String,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        let grant = EmergencyGrantId(id(&grant_id)?);
        self.with_released(|session| {
            self.ask_server(session, transport.as_ref(), |sync, client, store| {
                sync.deny_emergency_request(client, store, grant)
            })
        })
    }
}

impl ObsidianStore {
    fn ask_server<T>(
        &self,
        session: &mut Session,
        transport: &dyn SyncTransport,
        run: impl FnOnce(
            &mut SyncSession<LinkedWire<'_>>,
            &mut Client,
            &mut VaultStore,
        ) -> Result<T, SessionError>,
    ) -> Result<T, ObsidianError> {
        if session.store.linked_server().is_none() {
            return Err(ObsidianError::NotAllowed);
        }
        self.over_sync(&mut session.store, transport, run)
    }
}
