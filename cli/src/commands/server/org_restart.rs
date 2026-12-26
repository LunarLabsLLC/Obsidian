use data_encoding::HEXLOWER;
use obsidian_keys::{Fingerprint, PolicyRules};
use obsidian_sync::org::OrgId;
use obsidian_sync::org_owner::{OrgError, RestartOwner, RestartPreview};
use obsidian_sync::session::Session;
use obsidian_vault::{
    OrgRecoveryKeyTrust, OrgTrustError, OrgView, OwnerHandover, RestartedOwner, VaultStore,
};
use serde_json::{Value, json};

use super::linked;
use super::org::parse_org;
use super::org_forget::{BEFORE, shown_version};
use super::org_owner::{not_owned, parse_policy, rules_shown, shown};
use super::org_recovery::{org_error, own_identity, unknown_org};
use crate::commands::service_account::parse_fingerprint;
use crate::commands::{Reply, hex};
use crate::error::CliError;

pub fn restart_owner(
    store: &mut VaultStore,
    raw: &str,
    policy: Option<&str>,
) -> Result<Reply, CliError> {
    let org = parse_org(raw)?;
    let policy = policy.map(parse_policy).transpose()?;
    let (mut client, http) = linked(store)?;
    let mut session = Session::new(&http);
    let owned = session.owned_orgs(&client, store)?;
    if owned.is_some_and(|owned| !owned.contains(&org)) {
        return Err(not_owned(raw));
    }
    let outcome = session
        .restart_org_owner(&mut client, store, org, policy)
        .map_err(|error| org_error(error, raw))?;
    match outcome {
        RestartOwner::Current { owner, restarted } => {
            let mut text = format!("Organization {raw} already has your current keys\n");
            if restarted {
                text.push_str(&format!(
                    "It was restarted, so every member who has not confirmed you since then still has to\n{}",
                    tell_members(raw, &shown(&owner))
                ));
            }
            Ok(Reply::new(
                text,
                json!({
                    "org": raw,
                    "state": "current",
                    "owner_fingerprint": shown(&owner),
                    "restarted": restarted,
                }),
            ))
        }
        RestartOwner::HandOver { restarted } => {
            let confirmation = match restarted {
                true => {
                    "so it needs no second restart. Members who have not confirmed you since the last restart still have to, with your fingerprint after the handover"
                }
                false => "so nobody has to confirm you again",
            };
            Err(CliError::Undelivered(
                format!(
                    "this device still has the keys that own organization {raw}, {confirmation}. Run `obsidian server org hand-over {raw}`"
                ),
                json!({"org": raw, "state": "hand-over", "restarted": restarted}),
            ))
        }
        RestartOwner::Confirm(preview) => {
            let mine = own_identity(store, &client)?.fingerprint();
            let known = store.saved_org(org)?.filter(|saved| saved.forgotten);
            Err(unconfirmed_restart(
                org,
                &preview,
                &mine,
                known.map(|saved| saved.policy),
            ))
        }
        RestartOwner::Done { view, ended_key } => Ok(restarted(org, &view, ended_key)),
    }
}

fn unconfirmed_restart(
    org: OrgId,
    preview: &RestartPreview,
    mine: &Fingerprint,
    known_policy: Option<u64>,
) -> CliError {
    let id = hex(org.0);
    let replaced = preview.roster.owner().fingerprint();
    let hash = HEXLOWER.encode(&preview.policy.hash());
    let mut text = format!(
        "Organization {} ({id}) belongs to keys this device does not have. If another device of yours still has them, run `obsidian server org hand-over {id}` there instead: members then follow by themselves\n  owner's keys now           {}\n  your keys                  {}\n",
        preview.roster.name(),
        shown(&replaced),
        shown(mine),
    );
    if !preview.known_key {
        text.push_str("The owner's keys above were never keys of your account, so somebody else may have taken the organization over, or the server shows a false one\n");
    }
    text.push_str(&policy_shown(preview.policy.seq(), preview.policy.rules()));
    if let Some(known) = known_policy {
        text.push_str(&format!(
            "  policy version             {known}, this device knew before you forgot the organization\n"
        ));
    }
    if let Some(key) = &preview.recovery_key {
        text.push_str(&format!("  recovery key               {}\n", shown(key)));
    }
    text.push_str(&format!(
        "If the old keys are lost for good, you can restart the organization with your keys. It keeps its name, groups, vaults and these rules. The recovery key and every recovery enrolment end. Each member has to compare your new fingerprint with you: until then their device accepts neither the policy nor a recovery key of the organization, but vaults you share are not held back. This cannot be undone. To go on, run `obsidian server org restart-owner {id} --policy {hash}`"
    ));
    CliError::Undelivered(
        text,
        json!({
            "org": id,
            "state": "confirm",
            "owner_fingerprint": shown(&replaced),
            "owner_known": preview.known_key,
            "new_owner_fingerprint": shown(mine),
            "known_policy_version": known_policy,
            "policy": policy_json(preview.policy.seq(), &hash, preview.policy.rules()),
            "recovery_key": preview.recovery_key.as_ref().map(shown),
        }),
    )
}

fn tell_members(id: &str, fingerprint: &str) -> String {
    format!(
        "  your fingerprint           {fingerprint}\nTell each member this fingerprint in person or by call. They confirm it with `obsidian server org confirm-owner {id}`\n"
    )
}

fn restarted(org: OrgId, view: &OrgView, ended_key: Option<Fingerprint>) -> Reply {
    let id = hex(org.0);
    let mine = shown(&view.roster.owner().fingerprint());
    let mut text = format!(
        "Restarted organization {} ({id}) with your keys. Until a member has confirmed you, their device accepts neither its policy nor a recovery key. Shared vaults are not held back\n{}The organization has no recovery key now, and earlier recovery enrolments have ended\n",
        view.roster.name(),
        tell_members(&id, &mine),
    );
    let ended = ended_key.as_ref().map(shown);
    if let Some(key) = &ended {
        text.push_str(&format!(
            "The recovery key {key} has ended: this server and every member who confirms you refuse it from now on. The server keeps the account keys members sealed for it, and whoever has that recovery key and those copies can open them. If you did not make it, or it was lost or stolen together with your old keys, tell the members who enrolled for it to run `obsidian account rotate-keys`\n"
        ));
    }
    let handed_over = view.handover == OwnerHandover::Current;
    if !handed_over {
        text.push_str(&format!(
            "You replaced your keys again since this restart was signed. Run `obsidian server org hand-over {id}` now, before you tell anybody the fingerprint\n"
        ));
    }
    Reply::new(
        text,
        json!({
            "org": id,
            "state": "restarted",
            "owner_fingerprint": mine,
            "ended_recovery_key": ended,
            "hand_over_due": !handed_over,
        }),
    )
}

pub fn confirm_owner(
    store: &mut VaultStore,
    raw: &str,
    owner_fingerprint: Option<&str>,
    policy: Option<&str>,
) -> Result<Reply, CliError> {
    let org = parse_org(raw)?;
    let owner = owner_fingerprint.map(parse_fingerprint).transpose()?;
    let policy = policy.map(parse_policy).transpose()?;
    let (client, http) = linked(store)?;
    let forgotten = store.saved_org(org)?.filter(|saved| saved.forgotten);
    let mut session = Session::new(&http);
    let view = match (owner, policy) {
        (Some(owner), Some(policy)) => {
            session.confirm_org_owner(&client, store, org, owner, policy)
        }
        _ => session
            .check_org(&client, store, org, owner)
            .map(|checked| checked.map(|(_, view)| view)),
    };
    let view = match view {
        Err(OrgError::Trust(OrgTrustError::OwnerRestarted(restarted)))
            if owner.is_some_and(|given| given != restarted.newest) =>
        {
            Err(OrgError::Trust(OrgTrustError::OwnerMismatch))
        }
        view => view,
    };
    let view = view
        .map_err(|error| org_error(error, raw))?
        .ok_or_else(|| unknown_org(raw))?;
    if owner.is_some_and(|given| given != view.roster.owner().fingerprint()) {
        return Err(org_error(
            OrgError::Trust(OrgTrustError::OwnerMismatch),
            raw,
        ));
    }
    let accepted = store.saved_org(org)?.and_then(|saved| saved.recovery_key);
    let known = forgotten.and_then(|saved| saved.recovery_key);
    Ok(confirmed(org, &view, known, accepted))
}

type KeyHead = (u64, [u8; 32]);

fn recovery_key_change(
    known: KeyHead,
    accepted: Option<KeyHead>,
) -> Option<(&'static str, &'static str)> {
    match accepted {
        None => Some((
            "missing",
            "shows no signed recovery key, but this device knew one",
        )),
        Some(accepted) if accepted.0 < known.0 => Some((
            "older",
            "shows an older recovery key than the one this device knew",
        )),
        Some(accepted) if accepted.0 == known.0 && accepted != known => Some((
            "another",
            "shows another recovery key with the same version as the one this device knew",
        )),
        Some(_) => None,
    }
}

fn confirmed(
    org: OrgId,
    view: &OrgView,
    known: Option<KeyHead>,
    accepted: Option<KeyHead>,
) -> Reply {
    let id = hex(org.0);
    let fingerprint = shown(&view.roster.owner().fingerprint());
    let replaced = view.replaced_owner.as_ref().map(shown);
    let mut text = match (&replaced, view.owner_compared) {
        (Some(replaced), true) => format!(
            "Confirmed the owner's new keys for organization {} ({id}). This device no longer accepts the keys before them\n  before                     {replaced}\n",
            view.roster.name(),
        ),
        (_, true) => format!(
            "The owner of organization {} ({id}) is confirmed on this device\n",
            view.roster.name(),
        ),
        (_, false) => format!(
            "The owner of organization {} ({id}) replaced their keys and signed the change with the old ones, but nobody compared the new ones on this device. Ask the owner for their fingerprint in person or by call, then run `obsidian server org recovery status {id} --owner-fingerprint <HEX>`\n",
            view.roster.name(),
        ),
    };
    text.push_str(&format!("  owner's fingerprint        {fingerprint}\n"));
    text.push_str(&policy_shown(view.policy.seq(), view.policy.rules()));
    if replaced.is_some() && view.owner_compared {
        text.push_str("Your earlier recovery enrolments in this organization have ended\n");
    }
    let key = match &view.recovery_key {
        OrgRecoveryKeyTrust::Verified { key, .. } => Some(shown(&key.fingerprint())),
        OrgRecoveryKeyTrust::NotVerified(_) | OrgRecoveryKeyTrust::Missing => None,
    };
    let key_version = accepted.map(|(version, _)| version);
    let known_version = known.map(|(version, _)| version);
    let key_change = known.and_then(|known| recovery_key_change(known, accepted));
    if view.first_seen {
        text.push_str(&format!(
            "  recovery key               {}\n",
            shown_version(key_version),
        ));
        if let Some(key) = &key {
            text.push_str(&format!("  recovery key's fingerprint {key}\n"));
        }
        if known.is_some() {
            text.push_str(&format!(
                "  recovery key               {}, {BEFORE}\n",
                shown_version(known_version),
            ));
        }
        text.push_str("Compare these versions with the owner: this device cannot tell whether the server left out a newer one\n");
    }
    if let Some((_, change)) = key_change {
        text.push_str(&format!(
            "WARNING: the server {change} before you forgot the organization. That is expected only if what this device knew was false, or the owner restarted the organization or restored the server. Ask the owner in person or by call which recovery key is right, and compare its fingerprint with them before you enrol for it\n"
        ));
    }
    let hand_over_due = view.handover != OwnerHandover::Current;
    if hand_over_due {
        text.push_str(&format!(
            "You own this organization, but it still has keys you replaced. Run `obsidian server org hand-over {id}` now, before you tell anybody the fingerprint\n"
        ));
    }
    let hash = HEXLOWER.encode(&view.policy.hash());
    Reply::new(
        text,
        json!({
            "org": id,
            "first_check": view.first_seen,
            "recovery_key_version": key_version,
            "recovery_key": key,
            "known_recovery_key_version": known_version,
            "recovery_key_change": key_change.map(|(change, _)| change),
            "hand_over_due": hand_over_due,
            "state": if view.owner_compared { "confirmed" } else { "not-compared" },
            "owner_fingerprint": fingerprint,
            "owner_replaced_fingerprint": replaced,
            "policy": policy_json(view.policy.seq(), &hash, view.policy.rules()),
        }),
    )
}

pub(super) fn unconfirmed_owner(id: &str, restarted: &RestartedOwner) -> CliError {
    let (version, hash) = restarted.policy;
    let hash = HEXLOWER.encode(&hash);
    CliError::Undelivered(
        format!(
            "the owner of organization {id} started again with new keys, and the old keys did not sign the change. The owner may have lost them, but whoever runs the server could also have made this. This device accepts neither its policy nor a recovery key until you confirm the owner. Vaults shared with you are not held back\n  keys this device trusted   {}\n  keys the server shows now  {}\n{}Ask the owner for their fingerprint in person or by call, not in a message this server could change. If it is the second one above and you accept these rules, run `obsidian server org confirm-owner {id} --policy {hash} --owner-fingerprint <HEX>` with the fingerprint the owner told you. If it is not, do not confirm. Your recovery enrolments in this organization end with the confirmation",
            shown(&restarted.trusted),
            shown(&restarted.newest),
            policy_shown(version, restarted.rules),
        ),
        json!({
            "org": id,
            "state": "owner-restarted",
            "owner_trusted_fingerprint": shown(&restarted.trusted),
            "owner_shown_fingerprint": shown(&restarted.newest),
            "policy": policy_json(version, &hash, restarted.rules),
        }),
    )
}

pub(super) fn unconfirmed_policy(
    id: &str,
    (version, hash): (u64, [u8; 32]),
    rules: PolicyRules,
) -> CliError {
    let hash = HEXLOWER.encode(&hash);
    CliError::Undelivered(
        format!(
            "the policy hash you gave is not the one of organization {id}, so nothing was confirmed or saved. The policy may have changed since it was shown to you\n{}If you accept these rules, run `obsidian server org confirm-owner {id} --policy {hash} --owner-fingerprint <HEX>` with the fingerprint the owner told you",
            policy_shown(version, rules),
        ),
        json!({
            "org": id,
            "state": "policy-not-confirmed",
            "policy": policy_json(version, &hash, rules),
        }),
    )
}

pub(super) fn policy_shown(version: u64, rules: PolicyRules) -> String {
    format!(
        "  policy version             {version}\n{}",
        rules_shown(rules)
    )
}

pub(super) fn policy_json(version: u64, hash: &str, rules: PolicyRules) -> Value {
    json!({
        "version": version,
        "hash": hash,
        "two_step_required": rules.mfa_required,
        "external_sharing": rules.external_sharing,
    })
}
