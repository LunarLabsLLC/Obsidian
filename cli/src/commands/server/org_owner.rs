use data_encoding::HEXLOWER;
use obsidian_keys::Fingerprint;
use obsidian_sync::org::OrgId;
use obsidian_sync::org_owner::HandOver;
use obsidian_sync::session::Session;
use obsidian_vault::{OrgRecoveryKeyTrust, OrgView, VaultStore};
use serde_json::{Value, json};

use super::linked;
use super::org::parse_org;
use super::org_recovery::org_error;
use crate::commands::service_account::parse_fingerprint;
use crate::commands::{Reply, hex};
use crate::error::CliError;

#[derive(Default)]
pub struct Report {
    pub text: String,
    pub orgs: Vec<Value>,
    unfinished: bool,
}

pub fn hand_over(
    store: &mut VaultStore,
    org: Option<&str>,
    recovery_key: Option<&str>,
) -> Result<Reply, CliError> {
    let wanted = org.map(parse_org).transpose()?;
    let confirmed = recovery_key.map(parse_fingerprint).transpose()?;
    let report = run(store, wanted, confirmed)?.ok_or(CliError::ServerOutdated)?;
    if report.orgs.is_empty() {
        return Err(CliError::Invalid(match org {
            Some(org) => format!("you do not own organization {org} on this server"),
            None => "you own no organization on this server".to_owned(),
        }));
    }
    let details = json!({"organizations": report.orgs});
    if report.unfinished {
        return Err(CliError::Undelivered(
            report.text.trim_end().to_owned(),
            details,
        ));
    }
    Ok(Reply::new(report.text, details))
}

pub fn after_rotation(store: &mut VaultStore) -> Report {
    match run(store, None, None) {
        Ok(Some(report)) => report,
        Ok(None) => Report {
            text: "This server is too old to hand organizations over. If you own one, its members keep your replaced keys as the owner's, and its policy can no longer change.\n"
                .to_owned(),
            ..Report::default()
        },
        Err(why) => Report {
            text: format!(
                "Could not check whether you own an organization: {why}. If you do, run `obsidian server org hand-over` to give it your new keys.\n"
            ),
            ..Report::default()
        },
    }
}

fn run(
    store: &mut VaultStore,
    wanted: Option<OrgId>,
    confirmed: Option<Fingerprint>,
) -> Result<Option<Report>, CliError> {
    let (client, http) = linked(store)?;
    let mut session = Session::new(&http);
    let Some(owned) = session.owned_orgs(&client, store)? else {
        return Ok(None);
    };
    let mut report = Report::default();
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
                "current"
            }
            Ok(HandOver::Done(view)) => {
                report.text.push_str(&handed_over(&id, &view));
                "handed-over"
            }
            Ok(HandOver::ConfirmRecoveryKey(fingerprint)) => {
                let fingerprint = HEXLOWER.encode(&fingerprint.0);
                report.unfinished = true;
                report.text.push_str(&format!(
                    "Organization {id} is NOT handed over to your new keys yet, because it has a recovery key that needs your new signature. If you made the recovery key {fingerprint}, run `obsidian server org hand-over {id} --recovery-key {fingerprint}`. If you did not, somebody else published it: do not confirm it\n"
                ));
                "confirm-recovery-key"
            }
            Err(why) => {
                report.unfinished = true;
                report.text.push_str(&format!(
                    "Organization {id} is NOT handed over to your new keys: {}. Run `obsidian server org hand-over {id}` to try again\n",
                    org_error(why, &id)
                ));
                "failed"
            }
        };
        report.orgs.push(json!({"org": id, "state": state}));
    }
    Ok(Some(report))
}

fn handed_over(id: &str, view: &OrgView) -> String {
    let answer = |set: bool| if set { "yes" } else { "no" };
    let rules = view.policy.rules();
    let mut text = format!(
        "Handed organization {} ({id}) over to your new keys. Members see the change once and are asked to compare your fingerprint\n  your fingerprint           {}\n  requires two-step sign-in  {}\n  sharing outside allowed    {}\n",
        view.roster.name(),
        HEXLOWER.encode(&view.roster.owner().fingerprint().0),
        answer(rules.mfa_required),
        answer(rules.external_sharing),
    );
    if let OrgRecoveryKeyTrust::Verified { key, .. } = &view.recovery_key {
        text.push_str(&format!(
            "  recovery key               {}\n",
            HEXLOWER.encode(&key.fingerprint().0)
        ));
    }
    text
}
