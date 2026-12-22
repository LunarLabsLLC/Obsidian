use obsidian_sync::emergency::EmergencyGrantId;
use serde::Serialize;

use super::server::over_sync;
use crate::error::{AppError, AppResult};
use crate::vault::{Session, hex};

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryClaim {
    pub id: String,
    pub started_at: u64,
    pub ready_at: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyRequest {
    pub grant: String,
    pub requested_at: u64,
    pub release_at: u64,
}

fn parse_id(raw: &str) -> AppResult<[u8; 16]> {
    data_encoding::HEXLOWER
        .decode(raw.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| AppError::Invalid("use the full ID from the list".to_owned()))
}

impl Session {
    pub fn recovery_claims(&self) -> AppResult<Vec<RecoveryClaim>> {
        self.with(|open| {
            let live = self.live(open);
            let claims = over_sync(&mut open.store, live, |sync, client, store| {
                sync.recovery_claims(client, store)
            })?;
            open.listed_recoveries
                .extend(claims.iter().map(|claim| claim.claim));
            Ok(claims
                .iter()
                .map(|claim| RecoveryClaim {
                    id: hex(claim.claim),
                    started_at: claim.started_at / 1000,
                    ready_at: claim.ready_at / 1000,
                })
                .collect())
        })
    }

    pub fn cancel_recovery(&self, id: &str) -> AppResult<()> {
        let claim = parse_id(id)?;
        self.with(|open| {
            let live = self.live(open);
            let listed = &open.listed_recoveries;
            if !listed.contains(&claim) {
                return Err(AppError::Invalid(
                    "use the full ID from the list".to_owned(),
                ));
            }
            over_sync(&mut open.store, live, |sync, client, store| {
                sync.cancel_recovery(client, store, listed, claim)
            })
        })
    }

    pub fn emergency_requests(&self) -> AppResult<Vec<EmergencyRequest>> {
        self.with(|open| {
            let live = self.live(open);
            let requests = over_sync(&mut open.store, live, |sync, client, store| {
                sync.emergency_requests(client, store)
            })?;
            Ok(requests
                .iter()
                .map(|request| EmergencyRequest {
                    grant: hex(request.grant.0),
                    requested_at: request.requested_at,
                    release_at: request.release_at,
                })
                .collect())
        })
    }

    pub fn deny_emergency_request(&self, grant: &str) -> AppResult<()> {
        let grant = EmergencyGrantId(parse_id(grant)?);
        self.with(|open| {
            let live = self.live(open);
            over_sync(&mut open.store, live, |sync, client, store| {
                sync.deny_emergency_request(client, store, grant)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use obsidian_account::AccountId;
    use obsidian_crypto::RecoveryKey;
    use obsidian_sync::recovery::{RECOVERY_HOLD_MS, RecoveryStartRequest};
    use obsidian_sync::session::{HttpRequest, stamp};
    use obsidian_sync::{HttpMethod, RecoveryProof};

    use crate::error::AppError;
    use crate::sync::server::tests::server_with;
    use crate::vault::testing::{PASSWORD, Scratch};

    fn start_recovery(url: &str, account: &str, recovery_key: &str) {
        let key = RecoveryKey::parse(recovery_key).unwrap();
        let body = RecoveryStartRequest {
            account: AccountId::parse(account).unwrap().0,
        }
        .to_cbor();
        let stamp = stamp().unwrap();
        let proof = RecoveryProof::sign(
            &key.signing_key(),
            HttpMethod::Post,
            &format!("{url}/v1/recovery/claims"),
            stamp.now_secs,
            stamp.jti,
            &body,
            key.recovery_id(),
        )
        .unwrap();
        let response = crate::net::http(url)
            .unwrap()
            .exchange(HttpRequest::from_recovery(&proof, body))
            .unwrap();
        assert_eq!(response.status, 200);
    }

    #[test]
    fn a_vault_without_a_server_has_no_releases_to_list_or_cancel() {
        let scratch = Scratch::new("releases-unlinked");
        let session = &scratch.session;
        let id = "ab".repeat(16);
        assert_eq!(session.recovery_claims(), Err(AppError::Locked));
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let unlinked = || AppError::Invalid("not linked".to_owned());
        assert_eq!(session.recovery_claims(), Err(unlinked()));
        assert_eq!(
            session.cancel_recovery(&id),
            Err(AppError::Invalid(
                "use the full ID from the list".to_owned()
            ))
        );
        assert_eq!(session.emergency_requests(), Err(unlinked()));
        assert_eq!(session.deny_emergency_request(&id), Err(unlinked()));
        for malformed in ["", "ab", &"AB".repeat(16)] {
            assert!(matches!(
                session.cancel_recovery(malformed),
                Err(AppError::Invalid(_))
            ));
        }
    }

    #[test]
    fn a_started_recovery_is_listed_and_cancelled_only_when_the_server_confirms() {
        let Some(server) = server_with(&[]) else {
            return;
        };
        let scratch = Scratch::new("releases");
        let session = &scratch.session;
        let kit = session
            .create_account(PASSWORD, Some(&server.url), Some("owner@example.test"))
            .unwrap();
        session.confirm_kit(false).unwrap();
        assert_eq!(session.recovery_claims(), Ok(Vec::new()));
        assert_eq!(session.emergency_requests(), Ok(Vec::new()));
        assert!(matches!(
            session.deny_emergency_request(&"cd".repeat(16)),
            Err(AppError::Failed(_))
        ));

        start_recovery(&server.url, &kit.account, &kit.recovery_key);
        let claims = session.recovery_claims().unwrap();
        let [claim] = claims.as_slice() else {
            panic!("{claims:?}");
        };
        assert_eq!(claim.ready_at - claim.started_at, RECOVERY_HOLD_MS / 1000);
        assert_eq!(
            session.cancel_recovery(&"cd".repeat(16)),
            Err(AppError::Invalid(
                "use the full ID from the list".to_owned()
            ))
        );
        assert_eq!(session.recovery_claims().unwrap(), claims);

        session.cancel_recovery(&claim.id).unwrap();
        assert_eq!(session.recovery_claims(), Ok(Vec::new()));
        session.cancel_recovery(&claim.id).unwrap();

        start_recovery(&server.url, &kit.account, &kit.recovery_key);
        let running = session.recovery_claims().unwrap().remove(0);
        assert_ne!(running.id, claim.id);
        drop(server);
        assert!(matches!(
            session.cancel_recovery(&running.id),
            Err(AppError::Unreachable(_))
        ));
    }
}
