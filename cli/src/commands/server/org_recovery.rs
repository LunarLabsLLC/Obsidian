use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_keys::{
    OrgRecoveryEnrolment, OrgRecoveryPublic, OrgRecoveryRevocation, VerifiedIdentity,
    org_policy_digest,
};
use obsidian_sync::org::OrgId;
use obsidian_sync::org_owner::OrgError;
use obsidian_sync::org_recovery::{
    OrgRecoveryEnrolmentList, OrgRecoveryEnrolmentRecord, list_enrolments_request, revoke_request,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, Session, stamp};
use obsidian_sync::{Client, ClientRequest};
use obsidian_vault::{OrgRecoveryKeyTrust, OrgTrustError, OrgView, VaultStore};
use serde_json::json;

use super::org::parse_org;
use super::org_forget::forgotten_owner;
use super::org_restart::{unconfirmed_owner, unconfirmed_policy};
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
    UnverifiedKey,
    Outdated,
    Revoked,
    OtherKeys,
    OtherKeysListedRevoked,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::UnverifiedKey => "unverified-key",
            Self::Outdated => "outdated",
            Self::Revoked => "revoked",
            Self::OtherKeys => "other-keys",
            Self::OtherKeysListedRevoked => "other-keys-listed-revoked",
        }
    }

    fn explain(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::UnverifiedKey => "made for the unverified key above, and not revoked",
            Self::Outdated => {
                "outdated: made for an earlier recovery key or policy, but not revoked"
            }
            Self::Revoked => "revoked",
            Self::OtherKeys => {
                "cannot be checked: signed with account keys this device does not have"
            }
            Self::OtherKeysListedRevoked => {
                "the server lists it as revoked, which cannot be checked: signed with account keys this device does not have"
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
        let sealed_to = |key: &OrgRecoveryPublic| {
            key.fingerprint() == self.enrolment.ork_fingerprint()
                && *self.enrolment.policy_digest() == org_policy_digest(&view.policy)
        };
        match (self.other_keys, self.revoked, &view.recovery_key) {
            (true, true, _) => State::OtherKeysListedRevoked,
            (true, false, _) => State::OtherKeys,
            (false, true, _) => State::Revoked,
            (_, _, OrgRecoveryKeyTrust::Verified { key, .. }) if sealed_to(key) => State::Active,
            (_, _, OrgRecoveryKeyTrust::NotVerified(key)) if sealed_to(key) => State::UnverifiedKey,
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
    let (_, view) = Session::new(&http)
        .check_org(&client, store, org, owner)
        .map_err(|error| org_error(error, raw))?
        .ok_or_else(|| unknown_org(raw))?;
    let enrolments = own_enrolments(store, &client, &http, org, &me)?;
    Ok(report(org, &view, &enrolments))
}

pub(super) fn unknown_org(raw: &str) -> CliError {
    CliError::Invalid(format!(
        "organization {raw} does not exist, you are not a member of it, or the server runs an older version of Obsidian that shows this only to the owner; if you left it, `obsidian server org recovery revoke {raw}` still withdraws an enrolment you made"
    ))
}

fn report(org: OrgId, view: &OrgView, enrolments: &[Own]) -> Reply {
    let owner = view.roster.owner();
    let owner_fp = HEXLOWER.encode(&owner.fingerprint().0);
    let mut text = format!(
        "Organization  {} ({})\nOwner         {}\nFingerprint   {owner_fp}\n",
        view.roster.name(),
        hex(org.0),
        hex(owner.account().0),
    );
    let replaced = view
        .replaced_owner
        .map(|fingerprint| HEXLOWER.encode(&fingerprint.0));
    if let Some(replaced) = &replaced {
        let change = match view.restarted {
            true => {
                "you restarted the organization with new account keys, and the old ones did not sign the change"
            }
            false => {
                "the owner replaced their account keys and signed the change with the old ones"
            }
        };
        text.push_str(&format!(
            "              CHANGED: {change}\n              before: {replaced}\n"
        ));
    }
    if !view.owner_compared {
        text.push_str(&format!(
            "              NOT COMPARED: somebody who got hold of the old keys could have made this change; ask the owner for their fingerprint in person or by call, then run `obsidian server org recovery status {} --owner-fingerprint <HEX>`\n",
            hex(org.0)
        ));
    }
    text.push_str(&format!(
        "Policy        version {}, signed by the owner\n",
        view.policy.seq()
    ));
    let key = match &view.recovery_key {
        OrgRecoveryKeyTrust::Missing => {
            text.push_str("Recovery key  none\n");
            if replaced.is_some() {
                text.push_str("              a recovery key from before the owner's key change no longer counts\n");
            }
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
    if view.first_seen {
        text.push_str("First check   compare these versions with the owner: this device cannot tell whether the server left out a newer one\n");
    }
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
            "owner_replaced_fingerprint": replaced,
            "owner_restarted": view.restarted,
            "owner_compared": view.owner_compared,
            "policy_version": view.policy.seq(),
            "first_check": view.first_seen,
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
    let unmatched = |listed_revoked: bool| -> Vec<String> {
        enrolments
            .iter()
            .filter(|own| own.other_keys && own.revoked == listed_revoked)
            .map(|own| hex(own.enrolment.id().0))
            .collect()
    };
    let (remaining, unchecked) = (unmatched(false), unmatched(true));
    let mut text = match revoked.len() {
        0 => format!("nothing was revoked in organization {raw}\n"),
        revoked => format!(
            "Revoked {} in organization {raw}\n",
            count(revoked, "recovery enrolment")
        ),
    };
    push_ids(&mut text, &revoked);
    if !unchecked.is_empty() {
        text.push_str("The server lists these as revoked, which cannot be checked: they were signed with account keys this device does not have\n");
        push_ids(&mut text, &unchecked);
    }
    if !revoked.is_empty() {
        text.push_str("The server keeps its sealed copy of the account key, and this does not take back a copy that somebody else already has. `obsidian account rotate-keys` replaces the account keys.\n");
    }
    let details = json!({
        "org": raw,
        "revoked": revoked,
        "remaining": remaining,
        "listed_revoked_unchecked": unchecked,
    });
    if !remaining.is_empty() {
        text.push_str("NOT REVOKED: signed with account keys this device does not have, such as keys you have since replaced, so your current keys cannot revoke them\n");
        push_ids(&mut text, &remaining);
        return Err(CliError::Undelivered(text.trim_end().to_owned(), details));
    }
    if revoked.is_empty() && unchecked.is_empty() {
        return Err(CliError::Invalid(format!(
            "you have no recovery enrolment to revoke in organization {raw}"
        )));
    }
    if revoked.is_empty() {
        return Err(CliError::Undelivered(text.trim_end().to_owned(), details));
    }
    Ok(Reply::new(text, details))
}

fn push_ids(text: &mut String, ids: &[String]) {
    for id in ids {
        text.push_str(&format!("  {id}\n"));
    }
}

pub(super) fn own_identity(
    store: &VaultStore,
    client: &Client,
) -> Result<VerifiedIdentity, CliError> {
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
    read_list(&expect_ok(response)?, org, me)
}

fn read_list(bytes: &[u8], org: OrgId, me: &VerifiedIdentity) -> Result<Vec<Own>, CliError> {
    OrgRecoveryEnrolmentList::from_cbor(bytes)
        .map_err(|_| CliError::ServerOutdated)?
        .enrolments
        .into_iter()
        .filter(|record| record.member.into_array() == me.account().0)
        .map(|record| read_own(record, org, me))
        .collect()
}

fn read_own(
    record: OrgRecoveryEnrolmentRecord,
    org: OrgId,
    me: &VerifiedIdentity,
) -> Result<Own, CliError> {
    let raw = record.enrolment.ok_or_else(forged)?;
    let enrolment = OrgRecoveryEnrolment::from_cbor(&raw).map_err(unreadable)?;
    if enrolment.id().0 != record.id.into_array()
        || enrolment.org() != org
        || enrolment.member() != me.account()
    {
        return Err(forged());
    }
    let other_keys = enrolment.member_fingerprint() != me.fingerprint();
    if !other_keys {
        enrolment.verify_signature(me).map_err(|_| forged())?;
    }
    let revoked = match record.revocation {
        None => false,
        Some(_) if other_keys => true,
        Some(raw) => {
            let revocation = OrgRecoveryRevocation::from_cbor(&raw).map_err(unreadable)?;
            revocation.verify(org, me).map_err(|_| forged())?;
            if !revocation.revokes(&enrolment) {
                return Err(forged());
            }
            true
        }
    };
    Ok(Own {
        enrolment,
        other_keys,
        revoked,
    })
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
        "the server lists a recovery enrolment or revocation that does not match what your account signed"
            .to_owned(),
    )
}

pub(super) fn org_error(error: OrgError, org: &str) -> CliError {
    let error = match error {
        OrgError::Session(error) => return error.into(),
        OrgError::Unreadable(error) => return unreadable(error),
        OrgError::Trust(error) => error,
        OrgError::RestartUnsupported => {
            return CliError::Undelivered(
                format!(
                    "this server is too old to restart the owner of an organization, so nothing changed there. Run `obsidian server org restart-owner {org}` again after it is updated"
                ),
                json!({"org": org, "state": "server-outdated"}),
            );
        }
        OrgError::AlreadySigned(key) => {
            let signed = key.map_or_else(
                || "without a recovery key".to_owned(),
                |key| format!("with the recovery key {}", HEXLOWER.encode(&key.0)),
            );
            return CliError::Invalid(format!(
                "this device already signed the handover {signed}, and members may have seen it. Finish it first with `obsidian server org hand-over {org}` and no recovery key option. To choose again, replace your account keys once more with `obsidian account rotate-keys`"
            ));
        }
    };
    match error {
        OrgTrustError::OwnerUnknown => CliError::Invalid(format!(
            "this device has not checked organization {org} yet; ask its owner for their fingerprint, compare it in person or by call, and pass it with --owner-fingerprint"
        )),
        OrgTrustError::OwnerMismatch => CliError::Damaged(
            "the server names an organization owner whose keys do not match the fingerprint, or leaves out a key change this device has seen; nothing was accepted"
                .to_owned(),
        ),
        OrgTrustError::OwnerKeyMissing => CliError::Damaged(format!(
            "organization {org} belongs to your account, but this device does not have the keys that own it. Run `obsidian sync` and try again. If you replaced your account keys on another device, run `obsidian server org hand-over {org}` there. If none of your devices has the old keys any more, `obsidian server org restart-owner {org}` shows how to go on. If you never replaced your keys, somebody else may have taken the organization over"
        )),
        OrgTrustError::OwnerRestarted(restarted) => unconfirmed_owner(org, &restarted),
        OrgTrustError::OwnerForgotten(forgotten) => forgotten_owner(org, &forgotten),
        OrgTrustError::PolicyNotConfirmed { policy, rules } => {
            unconfirmed_policy(org, policy, rules)
        }
        OrgTrustError::Unverified(_) | OrgTrustError::Rollback(_) => CliError::Damaged(format!(
            "{error}; the server may have replaced it, and nothing was accepted"
        )),
        OrgTrustError::Store(error) => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use obsidian_crypto::SymmetricKey;
    use obsidian_keys::{
        DirectoryEntry, IdentityKeys, OrgRecoveryEnrolmentId, OrgRecoveryKey, Pin,
    };
    use serde_bytes::{ByteArray, ByteBuf};

    use super::*;

    const ORG: OrgId = OrgId([1; 16]);
    const ME: AccountId = AccountId([2; 16]);

    fn person(account: AccountId) -> (IdentityKeys, VerifiedIdentity) {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let identity = Pin::trust_on_first_use(&entry).unwrap().1;
        (keys, identity)
    }

    fn enrolment(org: OrgId, member: &(IdentityKeys, VerifiedIdentity)) -> OrgRecoveryEnrolment {
        OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId::generate().unwrap(),
            OrgRecoveryKey::generate(org).unwrap().public(),
            [3; 32],
            1,
            &SymmetricKey::generate().unwrap(),
            (&member.0, &member.1),
        )
        .unwrap()
    }

    fn record(
        enrolment: &OrgRecoveryEnrolment,
        revocation: Option<&OrgRecoveryRevocation>,
    ) -> OrgRecoveryEnrolmentRecord {
        OrgRecoveryEnrolmentRecord {
            id: ByteArray::new(enrolment.id().0),
            member: ByteArray::new(ME.0),
            enrolment: Some(ByteBuf::from(enrolment.to_cbor())),
            revocation: revocation.map(|revocation| ByteBuf::from(revocation.to_cbor())),
            superseded: false,
        }
    }

    fn refused(record: OrgRecoveryEnrolmentRecord, me: &VerifiedIdentity) -> bool {
        matches!(read_own(record, ORG, me), Err(CliError::Damaged(why))
            if why.contains("does not match what your account signed"))
    }

    #[test]
    fn a_listed_enrolment_must_be_the_one_this_account_signed_for_this_org() {
        let me = person(ME);
        let stranger = person(AccountId([4; 16]));
        let mine = enrolment(ORG, &me);
        let other = enrolment(ORG, &me);
        assert!(!read_own(record(&mine, None), ORG, &me.1).unwrap().revoked);

        let mut renamed = record(&mine, None);
        renamed.id = ByteArray::new(other.id().0);
        assert!(refused(renamed, &me.1));
        assert!(refused(
            record(&enrolment(OrgId([5; 16]), &me), None),
            &me.1
        ));
        assert!(refused(record(&enrolment(ORG, &stranger), None), &me.1));
        let mut withheld = record(&mine, None);
        withheld.enrolment = None;
        assert!(refused(withheld, &me.1));

        let revocation = mine.revoke((&me.0, &me.1)).unwrap();
        assert!(
            read_own(record(&mine, Some(&revocation)), ORG, &me.1)
                .unwrap()
                .revoked
        );
        assert!(refused(record(&other, Some(&revocation)), &me.1));
    }

    #[test]
    fn a_list_from_a_server_before_the_new_record_shape_names_the_old_server() {
        #[derive(serde::Serialize)]
        struct OldList {
            enrolments: Vec<OldRecord>,
        }
        #[derive(serde::Serialize)]
        struct OldRecord {
            enrolment: ByteBuf,
        }
        let me = person(ME);
        let old = OldList {
            enrolments: vec![OldRecord {
                enrolment: ByteBuf::from(enrolment(ORG, &me).to_cbor()),
            }],
        };
        let bytes = obsidian_sync::cbor::encode(&old);
        assert!(matches!(
            read_list(&bytes, ORG, &me.1),
            Err(CliError::ServerOutdated)
        ));
    }
}
