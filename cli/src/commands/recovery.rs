use obsidian_account::{AccountId, RootKeySlot, SecretKey, SessionKey};
use obsidian_crypto::RecoveryKey;
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_sync::recovery::{
    RecoveryClaim, RecoveryClaims, RecoveryRelease, RecoveryStartRequest, cancel_request,
    claims_request,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_sync::{Client, HttpMethod, RecoveryProof, SyncErrorBody, SyncErrorCode};
use obsidian_vault::VaultStore;
use serde_json::json;
use zeroize::Zeroizing;

use super::init::{kit, read_secret_key};
use super::server::{account_id, expect_ok, linked, signin};
use super::{Reply, date_time, hex};
use crate::error::CliError;
use crate::net::auth;
use crate::net::http::{Http, refusal};
use crate::paths::{Paths, private_dir, write_private};

fn claim_file(paths: &Paths) -> std::path::PathBuf {
    paths.data.join("recovery-claim")
}

fn discard(paths: &Paths) {
    let _ = paths.staged_secret_keys().forget();
    let _ = std::fs::remove_dir(paths.staged_dir());
}

fn asked(
    ask: &mut Option<impl FnOnce() -> Result<Zeroizing<String>, CliError>>,
) -> Result<Zeroizing<String>, CliError> {
    ask.take().ok_or(CliError::NoPassword)?()
}

fn interrupted(error: CliError) -> CliError {
    CliError::Invalid(format!(
        "{error}; the new Secret Key is kept on this computer, so run this command again with the same Recovery Key and password to finish"
    ))
}

fn fail_for_test(variable: &str, error: CliError) -> Result<(), CliError> {
    #[cfg(debug_assertions)]
    if std::env::var_os(variable).is_some() {
        return Err(error);
    }
    let _ = (variable, error);
    Ok(())
}

fn when(ms: u64) -> String {
    date_time(ms / 1000)
}

fn refused(response: &HttpResponse) -> CliError {
    match SyncErrorBody::from_cbor(&response.body).map(|body| body.error) {
        Ok(SyncErrorCode::Proof | SyncErrorCode::NotFound) => {
            CliError::Invalid("wrong Account ID or Recovery Key".to_owned())
        }
        _ => refusal(response),
    }
}

fn send(
    http: &Http,
    recovery_key: &RecoveryKey,
    account: AccountId,
    path: &str,
) -> Result<HttpResponse, CliError> {
    let body = RecoveryStartRequest { account: account.0 }.to_cbor();
    let stamp = stamp()?;
    let proof = RecoveryProof::sign(
        &recovery_key.signing_key(),
        HttpMethod::Post,
        &http.url(path),
        stamp.now_secs,
        stamp.jti,
        &body,
        recovery_key.recovery_id(),
    )?;
    http.exchange(HttpRequest::from_recovery(&proof, body))
}

pub fn recover(
    paths: &Paths,
    url: &str,
    wanted: &str,
    recovery: &str,
    new_password: impl FnOnce() -> Result<Zeroizing<String>, CliError>,
    kit_file: Option<&std::path::Path>,
    json: bool,
) -> Result<Reply, CliError> {
    let http = Http::new(url)?;
    let wanted = account_id(wanted)?;
    let recovery_key = RecoveryKey::parse(recovery.trim())
        .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))?;
    let saved = std::fs::read_to_string(claim_file(paths)).ok();
    if saved.is_some() {
        super::init::require_terminal_or_kit_file(kit_file, json)?;
    }
    if paths.store().exists() {
        return match saved {
            Some(_) => finish(paths, &new_password()?, recovery, kit_file),
            None => Err(CliError::AlreadyInitialised),
        };
    }
    let Some(saved) = saved else {
        let response = send(&http, &recovery_key, wanted, "/v1/recovery/claims")?;
        if !(200..300).contains(&response.status) {
            return Err(refused(&response));
        }
        let claim = RecoveryClaims::from_cbor(&response.body)?
            .claims
            .first()
            .copied()
            .ok_or_else(|| CliError::Server("the server sent no recovery claim".to_owned()))?;
        private_dir(&paths.data)?;
        write_private(
            &claim_file(paths),
            format!(
                "{} {} {}\n",
                hex(claim.claim),
                claim.ready_at,
                hex(wanted.0)
            )
            .as_bytes(),
        )?;
        return Ok(Reply::new(
            format!(
                "Recovery started. It is on hold until {} so that every enrolled device can see it on its next sync and cancel it with `obsidian server recovery --cancel`. Run this command again after then.\n",
                when(claim.ready_at)
            ),
            json!({"claim": hex(claim.claim), "ready_at": claim.ready_at, "held": true}),
        ));
    };
    let damaged = || CliError::Invalid("the saved recovery claim is damaged".to_owned());
    let mut fields = saved.split_whitespace();
    let (Some(claim), Some(ready_at), Some(account)) =
        (fields.next(), fields.next(), fields.next())
    else {
        return Err(damaged());
    };
    let account = data_encoding::HEXLOWER
        .decode(account.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .map(AccountId)
        .ok_or_else(damaged)?;
    if paths.secret_key().exists() {
        return Err(CliError::Invalid(format!(
            "{} is left from an earlier vault; move it away and run this command again",
            paths.secret_key().display()
        )));
    }
    let mut ask = Some(new_password);
    let mut password = None;
    if let Some(staged) = paths.staged_secret_keys().load() {
        let resumed = password.insert(asked(&mut ask)?);
        match signin(paths, url, &hex(account.0), resumed, staged.0.trim()) {
            Ok(_) => return finish(paths, resumed, recovery, kit_file),
            Err(CliError::WrongCredentials) => {}
            Err(error) => return Err(interrupted(error)),
        }
    }
    let response = send(
        &http,
        &recovery_key,
        account,
        &format!("/v1/recovery/claims/{claim}/release"),
    )?;
    let release = match response.status {
        200 => RecoveryRelease::from_cbor(&response.body)?,
        409 => {
            return Err(CliError::Invalid(format!(
                "the recovery is still on hold until {}",
                ready_at.parse().map_or_else(|_| ready_at.to_owned(), when)
            )));
        }
        404 if password.is_some() => {
            return Err(CliError::Invalid(
                "the saved Secret Key did not sign in and the recovery can no longer be restarted; run this command again with the password you chose the first time"
                    .to_owned(),
            ));
        }
        404 => {
            let _ = std::fs::remove_file(claim_file(paths));
            return Err(CliError::Invalid(
                "this recovery was cancelled from an enrolled device, already completed, or its Recovery Key was replaced"
                    .to_owned(),
            ));
        }
        _ => return Err(refused(&response)),
    };
    let slot = RootKeySlot::from_cbor(&release.recovery_slot)
        .map_err(|_| CliError::Server("the server sent a damaged recovery slot".to_owned()))?;
    let root_key = slot.open_recovery(account, &recovery_key).map_err(|_| {
        CliError::Invalid("that Recovery Key does not open this account".to_owned())
    })?;
    let password = match password {
        Some(password) => password,
        None => asked(&mut ask)?,
    };
    MASTER_PASSWORD_POLICY
        .check(&password, &[])
        .map_err(|violation| CliError::Invalid(violation.to_string()))?;
    let secret_key =
        SecretKey::generate().map_err(|_| CliError::Invalid("no randomness".to_owned()))?;
    let staged = paths.staged_secret_keys();
    private_dir(&paths.staged_dir())?;
    staged.save(&secret_key.encode(account))?;
    let reset = fail_for_test(
        "OBSIDIAN_TEST_REFUSE_CREDENTIAL_RESET",
        CliError::Invalid("stopped for the test".to_owned()),
    )
    .and_then(|()| {
        auth::reset_credential(
            &http,
            (
                account,
                release.login,
                &SessionKey::from_bytes(*release.session),
            ),
            slot.epoch(),
            &root_key,
            &secret_key,
            &password,
        )
    })
    .and_then(|()| {
        fail_for_test(
            "OBSIDIAN_TEST_FAIL_AFTER_CREDENTIAL_RESET",
            CliError::Unreachable("stopped for the test".to_owned()),
        )
    });
    if let Err(error) = reset {
        return Err(match error {
            CliError::Unreachable(_) => interrupted(error),
            error => {
                discard(paths);
                error
            }
        });
    }
    signin(
        paths,
        url,
        &hex(account.0),
        &password,
        &secret_key.encode(account),
    )
    .map_err(interrupted)?;
    finish(paths, &password, recovery, kit_file)
}

fn finish(
    paths: &Paths,
    password: &str,
    recovery: &str,
    kit_file: Option<&std::path::Path>,
) -> Result<Reply, CliError> {
    discard(paths);
    super::account::rotate_keys(paths, password, Some(recovery), None, false)?;
    let _ = std::fs::remove_file(claim_file(paths));
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    kit(
        "Recovered the account with a new password and Secret Key and replaced its keys",
        account,
        &read_secret_key(paths)?.encode(account),
        None,
        kit_file,
        Some("obsidian account rotate-secret-key"),
    )
    .map(|reply| reply.with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key()))
}

pub fn held(
    client: &Client,
    store: &VaultStore,
    http: &Http,
) -> Result<Vec<RecoveryClaim>, CliError> {
    let response = http.exchange(HttpRequest::from_client(&claims_request(
        client,
        store,
        stamp()?,
    )?))?;
    Ok(RecoveryClaims::from_cbor(&expect_ok(response)?)?.claims)
}

pub fn warning(claims: &[RecoveryClaim]) -> String {
    claims
        .iter()
        .map(|claim| {
            format!(
                "warning: someone with the Recovery Key started recovering this account on {}. From {} they can finish it with the Recovery Key. If it was not you, run `obsidian server recovery --cancel` and replace the Recovery Key.\n",
                when(claim.started_at),
                when(claim.ready_at)
            )
        })
        .collect()
}

fn cancel_confirmed(response: &HttpResponse) -> bool {
    response.status == 204
        || response.status == 404
            && SyncErrorBody::from_cbor(&response.body)
                .is_ok_and(|body| body.error == SyncErrorCode::NotFound)
}

pub fn claims(store: &VaultStore, cancel: bool) -> Result<Reply, CliError> {
    let (client, http) = linked(store)?;
    let claims = held(&client, store, &http)?;
    let listed = json!(
        claims
            .iter()
            .map(|claim| json!({"claim": hex(claim.claim), "started_at": claim.started_at, "ready_at": claim.ready_at}))
            .collect::<Vec<_>>()
    );
    if !cancel {
        let text = match claims.is_empty() {
            true => "No account recovery is on hold.\n".to_owned(),
            false => warning(&claims),
        };
        return Ok(Reply::new(text, json!({"claims": listed})));
    }
    for claim in &claims {
        let request = cancel_request(&client, store, claim.claim, stamp()?)?;
        let confirmed = http
            .exchange(HttpRequest::from_client(&request))
            .is_ok_and(|response| cancel_confirmed(&response));
        if !confirmed {
            return Err(CliError::Server(format!(
                "{} did not confirm the cancel. The recovery may still be running. Try again.",
                http.server
            )));
        }
    }
    Ok(Reply::new(
        format!(
            "Cancelled {} account {}. Whoever started it has the Recovery Key: replace it with `obsidian account replace-recovery-key`.\n",
            claims.len(),
            if claims.len() == 1 {
                "recovery"
            } else {
                "recoveries"
            }
        ),
        json!({"cancelled": listed}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, error: Option<SyncErrorCode>) -> HttpResponse {
        HttpResponse {
            status,
            body: error.map_or_else(Vec::new, |error| {
                SyncErrorBody {
                    error,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap()
            }),
        }
    }

    #[test]
    fn only_the_servers_own_not_found_confirms_a_cancel() {
        assert!(cancel_confirmed(&reply(204, None)));
        assert!(cancel_confirmed(&reply(404, Some(SyncErrorCode::NotFound))));
        assert!(!cancel_confirmed(&reply(404, None)));
        assert!(!cancel_confirmed(&HttpResponse {
            status: 404,
            body: b"<html>Not Found</html>".to_vec(),
        }));
        assert!(!cancel_confirmed(&reply(404, Some(SyncErrorCode::Proof))));
        assert!(!cancel_confirmed(&reply(200, None)));
    }
}
