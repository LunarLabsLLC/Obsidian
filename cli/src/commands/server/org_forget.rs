use data_encoding::HEXLOWER;
use obsidian_vault::{ForgottenOwner, SavedOrg, VaultStore};
use serde_json::json;

use super::org::parse_org;
use super::org_owner::{parse_hash, shown};
use super::org_restart::{policy_json, policy_shown};
use crate::commands::Reply;
use crate::error::CliError;

pub(super) const BEFORE: &str = "this device knew before you forgot it";

pub fn forget(store: &mut VaultStore, raw: &str, state: Option<&str>) -> Result<Reply, CliError> {
    let org = parse_org(raw)?;
    let confirmed = state
        .map(|state| parse_hash(state, "saved state"))
        .transpose()?;
    let saved = store.saved_org(org)?.ok_or_else(|| {
        CliError::Invalid(format!(
            "this device has saved nothing about organization {raw}, so there is nothing to forget"
        ))
    })?;
    if !saved.forgotten {
        if confirmed != Some(saved.state) {
            return Err(unconfirmed(raw, &saved, confirmed.is_some()));
        }
        store.forget_org(org, saved.state)?;
    }
    let recovery_key = saved.recovery_key.map(|(version, _)| version);
    Ok(Reply::new(
        format!(
            "This device forgot organization {raw} and accepts nothing from it until you confirm its owner, also after a restart\n  policy version             {}, {BEFORE}\n  recovery key               {}, {BEFORE}\nAsk the owner for their newest fingerprint in person or by call, not in a message this server could change, and compare these versions with them. Then run `obsidian server org confirm-owner {raw}`. If you own the organization and its old keys are lost, run `obsidian server org restart-owner {raw}` instead\n",
            saved.policy,
            shown_version(recovery_key),
        ),
        json!({
            "org": raw,
            "state": "forgotten",
            "known_policy_version": saved.policy,
            "known_recovery_key_version": recovery_key,
        }),
    ))
}

pub(super) fn shown_version(version: Option<u64>) -> String {
    version.map_or_else(
        || "none signed".to_owned(),
        |version| format!("version {version}"),
    )
}

fn unconfirmed(id: &str, saved: &SavedOrg, other_state: bool) -> CliError {
    let hash = HEXLOWER.encode(&saved.state);
    let recovery_key = saved.recovery_key.map(|(version, _)| version);
    let mut text = match other_state {
        true => "The hash you gave is not the one of the saved state, so nothing was forgotten. The state may have changed since it was shown to you\n".to_owned(),
        false => String::new(),
    };
    let compared = match saved.owner_compared {
        true => "",
        false => ", NOT compared with the owner on this device",
    };
    text.push_str(&format!(
        "This device has saved this about organization {id}, and nothing was changed yet\n  owner's fingerprint        {}{compared}\n  policy version             {}\n  recovery key               {}\n",
        shown(&saved.owner),
        saved.policy,
        shown_version(recovery_key),
    ));
    let signed = [
        ("handover", saved.signed_handover),
        ("restart", saved.signed_restart),
    ];
    for (step, key) in signed {
        if let Some(key) = key {
            let step = format!("{step} signed here, to");
            text.push_str(&format!("  {step:<27}{}\n", shown(&key)));
        }
    }
    text.push_str("Forget it only if the owner told you in person or by call that this is not the real state, or if you are the owner and know that the server lost it. If this device refuses what the server shows, the server may be the one that is wrong, and this memory is what protects you from it\nWhat you give up: this device can no longer notice that the server shows an older owner, policy or recovery key than these\nWhat happens then: it accepts nothing from the organization until you type the owner's newest fingerprint, also after a restart\nWhat stays: your vaults, your account keys, replaced keys an organization may still need, and a handover or restart signed here, which is sent only after you confirm the rules again\n");
    text.push_str(&format!(
        "To go on, run `obsidian server org forget {id} --state {hash}`"
    ));
    CliError::Undelivered(
        text,
        json!({
            "org": id,
            "state": "confirm",
            "saved_state": hash,
            "owner_fingerprint": shown(&saved.owner),
            "owner_compared": saved.owner_compared,
            "policy_version": saved.policy,
            "recovery_key_version": recovery_key,
            "signed_handover": saved.signed_handover.as_ref().map(shown),
            "signed_restart": saved.signed_restart.as_ref().map(shown),
        }),
    )
}

pub(super) fn forgotten_owner(id: &str, forgotten: &ForgottenOwner) -> CliError {
    let (version, hash) = forgotten.policy;
    let hash = HEXLOWER.encode(&hash);
    let ask = match &forgotten.own_key {
        Some(key) => format!(
            "You own this organization, and this device has the keys it is listed with\n  your fingerprint           {}\nIf you accept these rules,",
            shown(key)
        ),
        None => "Ask the owner for their newest fingerprint in person or by call, not in a message this server could change, and compare these versions with them. If you accept these rules,".to_owned(),
    };
    CliError::Undelivered(
        format!(
            "you made this device forget organization {id}, so it accepts nothing from it until you confirm its owner. Vaults shared with you are not held back\n{}  policy version             {}, {BEFORE}\n  recovery key               {}\n  recovery key               {}, {BEFORE}\n{ask} run `obsidian server org confirm-owner {id} --policy {hash} --owner-fingerprint <HEX>` with that fingerprint",
            policy_shown(version, forgotten.rules),
            forgotten.known_policy,
            shown_version(forgotten.recovery_key),
            shown_version(forgotten.known_recovery_key),
        ),
        json!({
            "org": id,
            "state": "owner-forgotten",
            "own_fingerprint": forgotten.own_key.as_ref().map(shown),
            "policy": policy_json(version, &hash, forgotten.rules),
            "recovery_key_version": forgotten.recovery_key,
            "known_policy_version": forgotten.known_policy,
            "known_recovery_key_version": forgotten.known_recovery_key,
        }),
    )
}
