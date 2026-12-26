use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_keys::{
    OrgPolicy, OrgRecoveryEnrolment, OrgRecoveryRevocation, OrgRoster, PublishedOrgRecoveryKey,
    VerifiedIdentity, org_policy_digest,
};
use obsidian_sync::org::{OrgId, policy_request, roster_request};
use obsidian_sync::org_recovery::{
    OrgRecoveryEnrolmentList, key_request, list_enrolments_request, revoke_request,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_sync::{Client, ClientRequest};
use obsidian_vault::{OrgRecoveryKeyTrust, OrgTrustError, OrgView, VaultStore};
use serde_json::json;

use super::org::parse_org;
use super::{expect_ok, linked};
use crate::args::OrgRecoveryCommand;
use crate::commands::service_account::{own_directory, parse_fingerprint};
use crate::commands::{Reply, count, hex};
use crate::error::CliError;
use crate::net::http::Http;

const COVERAGE: &str =
    "A recovery enrolment covers your whole account: every vault, your personal vaults included.\n";

pub fn execute(command: &OrgRecoveryCommand, store: &mut VaultStore) -> Result<Reply, CliError> {
    match command {
        OrgRecoveryCommand::Status {
            org,
            owner_fingerprint,
        } => status(store, org, owner_fingerprint.as_deref()),
        OrgRecoveryCommand::Revoke { org } => revoke(store, org),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Active,
    Outdated,
    Revoked,
    OtherKeys,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Outdated => "outdated",
            Self::Revoked => "revoked",
            Self::OtherKeys => "other-keys",
        }
    }

    fn explain(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Outdated => {
                "outdated: made for an earlier recovery key or policy, but not revoked"
            }
            Self::Revoked => "revoked",
            Self::OtherKeys => {
                "cannot be checked: signed with account keys this device does not have"
            }
        }
    }
}

struct Own {
    enrolment: OrgRecoveryEnrolment,
    other_keys: bool,
    revoked: bool,
}

impl Own {
    fn state(&self, view: &OrgView) -> State {
        let current = matches!(&view.recovery_key, OrgRecoveryKeyTrust::Verified { key, .. }
            if key.fingerprint() == self.enrolment.ork_fingerprint())
            && *self.enrolment.policy_digest() == org_policy_digest(&view.policy);
        match (self.other_keys, self.revoked, current) {
            (true, ..) => State::OtherKeys,
            (_, true, _) => State::Revoked,
            (.., true) => State::Active,
            _ => State::Outdated,
        }
    }
}

fn status(
    store: &mut VaultStore,
    raw: &str,
    owner_fingerprint: Option<&str>,
) -> Result<Reply, CliError> {
    let org = parse_org(raw)?;
    let owner = owner_fingerprint.map(parse_fingerprint).transpose()?;
    let (client, http) = linked(store)?;
    let me = own_identity(store, &client)?;
    let roster = send(&http, roster_request(&client, store, org, stamp()?)?)?;
    if roster.status == 404 {
        return Err(CliError::Invalid(format!(
            "organization {raw} does not exist or you are not a member of it; if you left it, `obsidian server org recovery revoke {raw}` still withdraws an enrolment you made"
        )));
    }
    let roster = OrgRoster::from_cbor(&expect_ok(roster)?).map_err(unreadable)?;
    let policy = expect_ok(send(&http, policy_request(&client, store, org, stamp()?)?)?)?;
    let policy = OrgPolicy::from_cbor(&policy).map_err(unreadable)?;
    let key = send(&http, key_request(&client, store, org, stamp()?)?)?;
    let key = match key.status {
        404 => None,
        _ => Some(PublishedOrgRecoveryKey::from_cbor(&expect_ok(key)?).map_err(unreadable)?),
    };
    let view = store
        .receive_org(org, owner, &roster, policy, key)
        .map_err(|error| untrusted(error, raw))?;
    let enrolments = own_enrolments(store, &client, &http, org, &me)?;
    Ok(report(org, &view, &enrolments))
}

fn report(org: OrgId, view: &OrgView, enrolments: &[Own]) -> Reply {
    let owner = view.roster.owner();
    let owner_fp = HEXLOWER.encode(&owner.fingerprint().0);
    let mut text = format!(
        "Organization  {} ({})\nOwner         {}\nFingerprint   {owner_fp}\nPolicy        version {}, signed by the owner\n",
        view.roster.name(),
        hex(org.0),
        hex(owner.account().0),
        view.policy.seq()
    );
    let key = match &view.recovery_key {
        OrgRecoveryKeyTrust::Missing => {
            text.push_str("Recovery key  none\n");
            json!({"state": "none"})
        }
        OrgRecoveryKeyTrust::NotVerified(key) => {
            let fingerprint = HEXLOWER.encode(&key.fingerprint().0);
            text.push_str(&format!(
                "Recovery key  {fingerprint}\n              NOT VERIFIED: the owner has not signed it, so the server could have replaced it\n"
            ));
            json!({"state": "not-verified", "fingerprint": fingerprint})
        }
        OrgRecoveryKeyTrust::Verified { key, seq } => {
            let fingerprint = HEXLOWER.encode(&key.fingerprint().0);
            text.push_str(&format!(
                "Recovery key  {fingerprint}\n              version {seq}, signed by the owner\n"
            ));
            json!({"state": "verified", "fingerprint": fingerprint, "version": seq})
        }
    };
    let mut listed = Vec::with_capacity(enrolments.len());
    if enrolments.is_empty() {
        text.push_str("Enrolments    the server lists none for your account\n");
    } else {
        text.push_str("Enrolments\n");
    }
    for own in enrolments {
        let state = own.state(view);
        let id = hex(own.enrolment.id().0);
        text.push_str(&format!("  {id}  {}\n", state.explain()));
        listed.push(json!({"id": id, "state": state.name(), "covers": "whole-account"}));
    }
    if !enrolments.is_empty() {
        text.push_str(COVERAGE);
    }
    if enrolments.iter().any(|own| !own.revoked && !own.other_keys) {
        text.push_str(&format!(
            "Withdraw it with `obsidian server org recovery revoke {}`\n",
            hex(org.0)
        ));
    }
    Reply::new(
        text,
        json!({
            "org": hex(org.0),
            "name": view.roster.name(),
            "owner": hex(owner.account().0),
            "owner_fingerprint": owner_fp,
            "policy_version": view.policy.seq(),
            "recovery_key": key,
            "enrolments": listed,
        }),
    )
}

fn revoke(store: &VaultStore, raw: &str) -> Result<Reply, CliError> {
    let org = parse_org(raw)?;
    let (client, http) = linked(store)?;
    let me = own_identity(store, &client)?;
    let keys = store.identity_keys()?;
    let enrolments = own_enrolments(store, &client, &http, org, &me)?;
    let mut revoked = Vec::new();
    for own in enrolments
        .iter()
        .filter(|own| !own.revoked && !own.other_keys)
    {
        let revocation = own.enrolment.revoke((&keys, &me))?;
        let request = revoke_request(&client, store, &revocation, stamp()?)?;
        expect_ok(send(&http, request)?)?;
        revoked.push(hex(own.enrolment.id().0));
    }
    let unmatched = enrolments.iter().any(|own| own.other_keys);
    if revoked.is_empty() {
        return Err(CliError::Invalid(if unmatched {
            "the only enrolments left here were signed with account keys this device does not have, such as keys you have since replaced; they cannot be checked or revoked with your current keys".to_owned()
        } else {
            format!("you have no recovery enrolment to revoke in organization {raw}")
        }));
    }
    let mut text = format!(
        "Revoked {} in organization {raw}\n",
        count(revoked.len(), "recovery enrolment")
    );
    for id in &revoked {
        text.push_str(&format!("  {id}\n"));
    }
    text.push_str("This does not take back a copy of the sealed account key that somebody already has. `obsidian account rotate-keys` replaces the account keys.\n");
    Ok(Reply::new(text, json!({"org": raw, "revoked": revoked})))
}

fn own_identity(store: &VaultStore, client: &Client) -> Result<VerifiedIdentity, CliError> {
    Ok(own_directory(store, AccountId(client.state().account().0))?.1)
}

fn own_enrolments(
    store: &VaultStore,
    client: &Client,
    http: &Http,
    org: OrgId,
    me: &VerifiedIdentity,
) -> Result<Vec<Own>, CliError> {
    let response = send(http, list_enrolments_request(client, store, org, stamp()?)?)?;
    if response.status == 404 {
        return Ok(Vec::new());
    }
    OrgRecoveryEnrolmentList::from_cbor(&expect_ok(response)?)?
        .enrolments
        .into_iter()
        .filter(|record| record.member.into_array() == me.account().0)
        .map(|record| {
            let raw = record.enrolment.ok_or_else(forged)?;
            let enrolment = OrgRecoveryEnrolment::from_cbor(&raw).map_err(unreadable)?;
            if enrolment.id().0 != record.id.into_array()
                || enrolment.org() != org
                || enrolment.member() != me.account()
            {
                return Err(forged());
            }
            let other_keys = enrolment.member_fingerprint() != me.fingerprint();
            let mut revoked = false;
            if !other_keys {
                enrolment.verify_signature(me).map_err(|_| forged())?;
                if let Some(raw) = record.revocation {
                    let revocation = OrgRecoveryRevocation::from_cbor(&raw).map_err(unreadable)?;
                    revocation.verify(org, me).map_err(|_| forged())?;
                    revoked = revocation.revokes(&enrolment);
                }
            }
            Ok(Own {
                enrolment,
                other_keys,
                revoked,
            })
        })
        .collect()
}

fn send(http: &Http, request: ClientRequest) -> Result<HttpResponse, CliError> {
    http.exchange(HttpRequest::from_client(&request))
}

fn unreadable(error: obsidian_keys::KeyError) -> CliError {
    CliError::Damaged(format!(
        "the server returned organization data this version cannot read: {error}"
    ))
}

fn forged() -> CliError {
    CliError::Damaged(
        "the server lists a recovery enrolment or revocation that your account did not sign"
            .to_owned(),
    )
}

fn untrusted(error: OrgTrustError, org: &str) -> CliError {
    match error {
        OrgTrustError::OwnerUnknown => CliError::Invalid(format!(
            "this device has not checked organization {org} yet; ask its owner for their fingerprint, compare it in person or by call, and pass it with --owner-fingerprint"
        )),
        OrgTrustError::OwnerMismatch => CliError::Damaged(
            "the server names an organization owner whose keys do not match the fingerprint; nothing was accepted"
                .to_owned(),
        ),
        OrgTrustError::Unverified(_) | OrgTrustError::Rollback(_) => CliError::Damaged(format!(
            "{error}; the server may have replaced it, and nothing was accepted"
        )),
        OrgTrustError::Store(error) => error.into(),
    }
}
