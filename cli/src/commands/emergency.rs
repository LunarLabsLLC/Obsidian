use data_encoding::HEXLOWER;
use obsidian_keys::EmergencyGrantId;
use obsidian_sync::SyncErrorBody;
use obsidian_sync::emergency::{deny_access, request_access, revoke_grant};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_vault::VaultStore;
use serde_json::json;

use super::server::linked;
use super::{Reply, hex};
use crate::args::EmergencyCommand;
use crate::error::CliError;
use crate::net::http::refusal;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Request,
    Deny,
    Revoke,
}

impl Action {
    fn conflict(self) -> &'static str {
        match self {
            Self::Request => "this emergency grant was already denied or revoked",
            Self::Deny => "this emergency grant was revoked, or nobody has requested access yet",
            Self::Revoke => "the grant changed while it was being revoked; try again",
        }
    }
}

pub fn execute(command: &EmergencyCommand, store: &VaultStore) -> Result<Reply, CliError> {
    match command {
        EmergencyCommand::Request { grant } => run(store, Action::Request, grant),
        EmergencyCommand::Deny { grant } => run(store, Action::Deny, grant),
        EmergencyCommand::Revoke { grant } => run(store, Action::Revoke, grant),
    }
}

fn run(store: &VaultStore, action: Action, raw: &str) -> Result<Reply, CliError> {
    let grant = parse_grant_id(raw)?;
    let (client, http) = linked(store)?;
    let request = match action {
        Action::Request => request_access(&client, store, grant, stamp()?)?,
        Action::Deny => deny_access(&client, store, grant, stamp()?)?,
        Action::Revoke => revoke_grant(&client, store, grant, stamp()?)?,
    };
    outcome(
        action,
        grant,
        http.exchange(HttpRequest::from_client(&request))?,
    )?;
    Ok(reply(action, grant))
}

fn reply(action: Action, grant: EmergencyGrantId) -> Reply {
    let grant_hex = hex(grant.0);
    let (text, state) = match action {
        Action::Request => (
            format!(
                "Requested emergency access to grant {grant_hex}. The owner is notified and can deny it until the waiting period ends.\n"
            ),
            "requested",
        ),
        Action::Deny => (
            format!("Denied the emergency access request on grant {grant_hex}.\n"),
            "denied",
        ),
        Action::Revoke => (
            format!(
                "Revoked emergency grant {grant_hex}. Future release is stopped; anything already released is not erased.\n"
            ),
            "revoked",
        ),
    };
    Reply::new(text, json!({"grant_id": grant_hex, "state": state}))
}

fn parse_grant_id(raw: &str) -> Result<EmergencyGrantId, CliError> {
    HEXLOWER
        .decode(raw.trim().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(EmergencyGrantId)
        .ok_or_else(|| {
            CliError::Invalid("expected a 32-digit lowercase hex emergency grant ID".to_owned())
        })
}

fn outcome(
    action: Action,
    grant: EmergencyGrantId,
    response: HttpResponse,
) -> Result<(), CliError> {
    if (200..300).contains(&response.status) {
        return Ok(());
    }
    let code = SyncErrorBody::from_cbor(&response.body)
        .ok()
        .map(|body| body.error.as_str().to_owned());
    match (response.status, code.as_deref()) {
        (404, Some("not-found")) => Err(CliError::NotFound(format!(
            "emergency grant {}",
            hex(grant.0)
        ))),
        (409, Some("conflict")) => Err(CliError::Invalid(action.conflict().to_owned())),
        (403, Some("unsupported")) => Err(CliError::Server(
            "the server refused: this operation requires an enrolled native device".to_owned(),
        )),
        _ => Err(refusal(&response)),
    }
}

#[cfg(test)]
mod tests {
    use obsidian_sync::SyncErrorCode;

    use super::*;

    fn failure(status: u16, error: SyncErrorCode) -> HttpResponse {
        HttpResponse {
            status,
            body: SyncErrorBody {
                error,
                head: None,
                retry_after: None,
            }
            .to_cbor()
            .unwrap(),
        }
    }

    #[test]
    fn grant_ids_require_strict_lowercase_hex() {
        assert_eq!(
            parse_grant_id(&"a1".repeat(16)).unwrap(),
            EmergencyGrantId([0xa1; 16])
        );
        assert!(parse_grant_id(&"A1".repeat(16)).is_err());
        assert!(parse_grant_id("a1").is_err());
        assert!(parse_grant_id(&"zz".repeat(16)).is_err());
    }

    #[test]
    fn successful_and_idempotent_replies_are_accepted() {
        for status in [200, 204] {
            let response = HttpResponse {
                status,
                body: Vec::new(),
            };
            assert!(outcome(Action::Revoke, EmergencyGrantId([1; 16]), response).is_ok());
        }
    }

    #[test]
    fn refusals_map_to_clear_errors_per_action() {
        let grant = EmergencyGrantId([2; 16]);
        let missing = outcome(
            Action::Request,
            grant,
            failure(404, SyncErrorCode::NotFound),
        )
        .unwrap_err();
        assert!(matches!(missing, CliError::NotFound(what) if what.contains(&"02".repeat(16))));
        for action in [Action::Request, Action::Deny, Action::Revoke] {
            let conflict =
                outcome(action, grant, failure(409, SyncErrorCode::Conflict)).unwrap_err();
            assert!(matches!(conflict, CliError::Invalid(why) if why == action.conflict()));
        }
        let unsupported = outcome(
            Action::Revoke,
            grant,
            failure(403, SyncErrorCode::Unsupported),
        )
        .unwrap_err();
        assert!(matches!(unsupported, CliError::Server(why) if why.contains("native device")));
    }
}
