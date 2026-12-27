use std::io::Read;
use std::path::Path;

use data_encoding::HEXLOWER;
use obsidian_keys::{Fingerprint, OrgRecoveryPublic, PolicyRules};
use obsidian_sync::org::OrgId;
use obsidian_sync::org_owner::{
    Confirmed, HandOver, HandedOver, OrgError, RecoveryKeyChoice, Unconfirmed,
};
use obsidian_sync::session::Session;
use obsidian_vault::{OrgRecoveryKeyTrust, OrgTrustError, SignInReplaced, VaultStore};
use serde_json::{Value, json};

use super::linked;
use super::org::parse_org;
use super::org_recovery::org_error;
use crate::commands::device::{sign_in_json, sign_in_warning};
use crate::commands::service_account::parse_fingerprint;
use crate::commands::{Reply, hex};
use crate::error::CliError;

const MAX_RECOVERY_KEY_FILE_LEN: u64 = 2048;

pub enum KeyArg<'a> {
    Keep(&'a str),
    Replace(&'a Path),
    Remove,
}

pub struct Report {
    pub text: String,
    orgs: Option<Vec<Value>>,
    unfinished: bool,
    sign_in: Option<SignInReplaced>,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            text: String::new(),
            orgs: Some(Vec::new()),
            unfinished: false,
            sign_in: None,
        }
    }
}

impl Report {
    fn unchecked(text: String) -> Self {
        Self {
            text,
            orgs: None,
            unfinished: true,
            sign_in: None,
        }
    }

    fn with_sign_in(mut self, store: &VaultStore) -> Result<Self, CliError> {
        self.sign_in = store.sign_in_replaced()?;
        self.text.push_str(&sign_in_warning(self.sign_in.as_ref()));
        Ok(self)
    }

    pub fn json(&self) -> Value {
        json!(self.orgs)
    }

    pub fn sign_in_json(&self) -> Value {
        sign_in_json(self.sign_in.as_ref())
    }

    pub fn with_failure(&self, why: CliError) -> CliError {
        if !self.unfinished && self.sign_in.is_none() {
            return why;
        }
        let text = format!("{why}\n{}", self.text.trim_end());
        let mut details = match why {
            CliError::Undelivered(_, details) => details,
            _ => json!({}),
        };
        details["organizations"] = self.json();
        details["sign_in_replaced"] = self.sign_in_json();
        CliError::Undelivered(text, details)
    }
}

pub fn hand_over(
    store: &mut VaultStore,
    org: Option<&str>,
    recovery_key: Option<KeyArg<'_>>,
    policy: Option<&str>,
) -> Result<Reply, CliError> {
    let wanted = org.map(parse_org).transpose()?;
    let recovery_key = match recovery_key {
        None => None,
        Some(KeyArg::Keep(confirmed)) => {
            Some(RecoveryKeyChoice::Keep(parse_fingerprint(confirmed)?))
        }
        Some(KeyArg::Replace(file)) => Some(RecoveryKeyChoice::Replace(Box::new(
            load_recovery_key(file, wanted)?,
        ))),
        Some(KeyArg::Remove) => Some(RecoveryKeyChoice::Remove),
    };
    let policy = policy.map(parse_policy).transpose()?;
    let confirmed = Confirmed {
        recovery_key,
        policy,
    };
    let report = run(store, wanted, &confirmed)?.ok_or(CliError::ServerOutdated)?;
    let details = json!({"organizations": report.json()});
    if report.orgs.is_none_or(|orgs| orgs.is_empty()) {
        return Err(org.map_or_else(
            || CliError::Invalid("you own no organization on this server".to_owned()),
            not_owned,
        ));
    }
    if report.unfinished {
        return Err(CliError::Undelivered(
            report.text.trim_end().to_owned(),
            details,
        ));
    }
    Ok(Reply::new(report.text, details))
}

pub(super) fn not_owned(org: &str) -> CliError {
    CliError::Invalid(format!("you do not own organization {org} on this server"))
}

pub(super) fn parse_policy(policy: &str) -> Result<[u8; 32], CliError> {
    parse_hash(policy, "policy")
}

pub(super) fn parse_hash(hash: &str, what: &str) -> Result<[u8; 32], CliError> {
    HEXLOWER
        .decode(hash.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| CliError::Invalid(format!("expected a 64-digit lowercase hex {what} hash")))
}

fn load_recovery_key(file: &Path, org: Option<OrgId>) -> Result<OrgRecoveryPublic, CliError> {
    let invalid = |why: &str| CliError::Invalid(format!("{} {why}", file.display()));
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|opened| {
            opened
                .take(MAX_RECOVERY_KEY_FILE_LEN + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| invalid(&format!("cannot be read: {error}")))?;
    let key = OrgRecoveryPublic::from_cbor(&bytes)
        .map_err(|_| invalid("is not the public recovery key of an organization"))?;
    if org != Some(key.org()) {
        return Err(invalid("is the recovery key of another organization"));
    }
    Ok(key)
}

pub fn after_rotation(store: &mut VaultStore) -> Result<Report, CliError> {
    let report = match run(store, None, &Confirmed::default()) {
        Ok(Some(report)) => report,
        Ok(None) => Report::unchecked(
            "This server is too old to hand organizations over. This device keeps your replaced keys. If you own an organization, run `obsidian server org hand-over` here after the server is updated; until then members keep your replaced keys as the owner's and the policy cannot change.\n"
                .to_owned(),
        ),
        Err(why) => Report::unchecked(format!(
            "Could not check whether you own an organization: {why}. If you do, run `obsidian server org hand-over` to give it your new keys.\n"
        )),
    };
    report.with_sign_in(store)
}

pub fn after_failure(store: &VaultStore, why: CliError) -> Result<CliError, CliError> {
    let report = Report {
        orgs: None,
        ..Report::default()
    };
    Ok(report.with_sign_in(store)?.with_failure(why))
}

fn run(
    store: &mut VaultStore,
    wanted: Option<OrgId>,
    confirmed: &Confirmed,
) -> Result<Option<Report>, CliError> {
    let (client, http) = linked(store)?;
    let mut session = Session::new(&http);
    let Some(owned) = session.owned_orgs(&client, store)? else {
        return Ok(None);
    };
    let mut report = Report::default();
    let mut orgs = Vec::new();
    let mut all_checked = wanted.is_none();
    for org in owned
        .into_iter()
        .filter(|org| wanted.is_none_or(|wanted| wanted == *org))
    {
        let id = hex(org.0);
        let state = match session.hand_over_org(&client, store, org, confirmed) {
            Ok(HandOver::Current) => {
                report.text.push_str(&format!(
                    "Organization {id} already has your current keys\n"
                ));
                json!({"org": id, "state": "current"})
            }
            Ok(HandOver::Done(done)) => {
                report.text.push_str(&handed_over(&id, &done));
                let dropped: Vec<_> = done.dropped_keys.iter().map(shown).collect();
                json!({"org": id, "state": "handed-over", "dropped_recovery_keys": dropped})
            }
            Ok(HandOver::Confirm(missing)) => {
                report.unfinished = true;
                report.text.push_str(&unconfirmed(&id, &missing));
                json!({
                    "org": id,
                    "state": "confirm",
                    "recovery_key": missing.recovery_key.as_ref().map(shown),
                    "policy": missing.policy.map(|(hash, rules)| json!({
                        "hash": HEXLOWER.encode(&hash),
                        "two_step_required": rules.mfa_required,
                        "external_sharing": rules.external_sharing,
                    })),
                })
            }
            Err(why) => {
                report.unfinished = true;
                all_checked &= why == OrgError::Trust(OrgTrustError::OwnerKeyMissing);
                let again = match why {
                    OrgError::Trust(OrgTrustError::OwnerForgotten(_)) => String::new(),
                    _ => format!(". Run `obsidian server org hand-over {id}` to try again"),
                };
                let why = org_error(why, &id).to_string();
                report.text.push_str(&format!(
                    "Organization {id} is NOT handed over to your new keys: {why}{again}\n"
                ));
                json!({"org": id, "state": "failed", "error": why})
            }
        };
        orgs.push(state);
    }
    if all_checked {
        store.keep_replaced_keys(false)?;
    }
    report.orgs = Some(orgs);
    Ok(Some(report))
}

pub(super) fn shown(key: &Fingerprint) -> String {
    HEXLOWER.encode(&key.0)
}

pub(super) fn rules_shown(rules: PolicyRules) -> String {
    let answer = |set: bool| if set { "yes" } else { "no" };
    format!(
        "  requires two-step sign-in  {}\n  sharing outside allowed    {}\n",
        answer(rules.mfa_required),
        answer(rules.external_sharing),
    )
}

fn unconfirmed(id: &str, missing: &Unconfirmed) -> String {
    let mut text = format!(
        "Organization {id} is NOT handed over to your new keys yet. Somebody who stole your old keys could have changed what is shown here, so check it first\n"
    );
    let mut command = format!("obsidian server org hand-over {id}");
    if let Some((hash, rules)) = &missing.policy {
        text.push_str(&rules_shown(*rules));
        command.push_str(&format!(" --policy {}", HEXLOWER.encode(hash)));
    }
    let key = missing.recovery_key.as_ref().map(shown);
    let chosen = |choice: &str| format!("`{command} {choice}`");
    match key {
        None => text.push_str(&format!("To sign it with your new keys, run `{command}`\n")),
        Some(key) => text.push_str(&format!(
            "  recovery key               {key}\nIf you made this recovery key, run {}. If you did not, do not confirm it: run {} to remove it, or {} to replace it with your own\n",
            chosen(&format!("--recovery-key {key}")),
            chosen("--no-recovery-key"),
            chosen("--new-recovery-key <FILE>"),
        )),
    }
    if missing.policy.is_some() {
        text.push_str("The handover keeps these rules. If they are not yours, change them as soon as it is done\n");
    }
    text
}

fn handed_over(id: &str, HandedOver { view, dropped_keys }: &HandedOver) -> String {
    let mut text = format!(
        "Handed organization {} ({id}) over to your new keys. Members see the change once and are asked to compare your fingerprint\n  your fingerprint           {}\n{}",
        view.roster.name(),
        shown(&view.roster.owner().fingerprint()),
        rules_shown(view.policy.rules()),
    );
    match &view.recovery_key {
        OrgRecoveryKeyTrust::Verified { key, .. } => text.push_str(&format!(
            "  recovery key               {}\nRecovery enrolments made before this have ended, so members have to enrol again\n",
            shown(&key.fingerprint())
        )),
        OrgRecoveryKeyTrust::NotVerified(key) => text.push_str(&format!(
            "  recovery key               {}, NOT signed with your keys, so members do not trust it\nRecovery enrolments made before this have ended\n",
            shown(&key.fingerprint())
        )),
        OrgRecoveryKeyTrust::Missing => text.push_str(
            "  recovery key               none\nRecovery enrolments made before this have ended\n",
        ),
    }
    for key in dropped_keys {
        text.push_str(&format!(
            "The recovery key {} no longer counts. If you did not make it, somebody else may be able to open the accounts of members who enrolled for it. Tell those members to run `obsidian account rotate-keys`\n",
            shown(key)
        ));
    }
    text
}
