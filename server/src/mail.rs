use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use obsidian_keys::EmergencyGrantId;

use crate::config::SmtpConfig;

const IMPLICIT_TLS_PORT: u16 = 465;

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("smtp: {0}")]
    Smtp(#[from] lettre::transport::smtp::Error),
    #[error("message: {0}")]
    Message(#[from] lettre::error::Error),
    #[error("address: {0}")]
    Address(#[from] lettre::address::AddressError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyNotice {
    Requested {
        grant_id: EmergencyGrantId,
        waiting_period_secs: u64,
        release_at: u64,
    },
    Denied {
        grant_id: EmergencyGrantId,
    },
    Revoked {
        grant_id: EmergencyGrantId,
    },
    Released {
        grant_id: EmergencyGrantId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMessage {
    pub subject: &'static str,
    pub body: String,
}

impl EmergencyNotice {
    pub fn render(&self, public_url: &str) -> MailMessage {
        match *self {
            Self::Requested {
                grant_id,
                waiting_period_secs,
                release_at,
            } => {
                let grant_hex = data_encoding::HEXLOWER.encode(&grant_id.0);
                let waiting_period = format_duration(waiting_period_secs);
                let release_utc = format_utc(release_at);
                MailMessage {
                    subject: "Obsidian emergency access requested",
                    body: format!(
                        "An emergency contact requested access to your Obsidian account on \
                         {public_url}.\n\n\
                         Grant ID: {grant_hex}\n\
                         Waiting period: {waiting_period}\n\
                         Earliest release: {release_utc}\n\n\
                         If you did not expect this request, open Obsidian on a device you trust \
                         and deny it before the waiting period ends.\n",
                    ),
                }
            }
            Self::Denied { grant_id } => {
                let grant_hex = data_encoding::HEXLOWER.encode(&grant_id.0);
                MailMessage {
                    subject: "Obsidian emergency access denied",
                    body: format!(
                        "An emergency access request on your Obsidian account on {public_url} \
                         was denied.\n\n\
                         Grant ID: {grant_hex}\n\n\
                         This emergency grant will not be released. If you did not make this \
                         change, review your devices in Obsidian.\n",
                    ),
                }
            }
            Self::Revoked { grant_id } => {
                let grant_hex = data_encoding::HEXLOWER.encode(&grant_id.0);
                MailMessage {
                    subject: "Obsidian emergency grant revoked",
                    body: format!(
                        "An emergency access grant on your Obsidian account on {public_url} \
                         was revoked.\n\n\
                         Grant ID: {grant_hex}\n\n\
                         This emergency grant can no longer be requested or released. If you did \
                         not make this change, review your devices in Obsidian.\n",
                    ),
                }
            }
            Self::Released { grant_id } => {
                let grant_hex = data_encoding::HEXLOWER.encode(&grant_id.0);
                MailMessage {
                    subject: "Obsidian emergency access released",
                    body: format!(
                        "The waiting period of an emergency access request on your Obsidian \
                         account on {public_url} ended, and your emergency contact can now read \
                         the vaults in the grant.\n\n\
                         Grant ID: {grant_hex}\n\n\
                         If you did not expect this, open Obsidian on a device you trust and \
                         revoke the grant. Revoking stops future reads. It does not erase what \
                         the contact already saw.\n",
                    ),
                }
            }
        }
    }
}

fn format_duration(secs: u64) -> String {
    let units = [
        (86_400, "day", "days"),
        (3_600, "hour", "hours"),
        (60, "minute", "minutes"),
        (1, "second", "seconds"),
    ];
    let mut remaining = secs;
    let mut parts = Vec::new();
    for (unit_secs, singular, plural) in units {
        let count = remaining / unit_secs;
        remaining %= unit_secs;
        if count > 0 {
            let label = if count == 1 { singular } else { plural };
            parts.push(format!("{count} {label}"));
        }
    }
    if parts.is_empty() {
        "0 seconds".to_owned()
    } else {
        parts.join(", ")
    }
}

pub fn format_utc(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let seconds = unix_secs % 86_400;
    let shifted = i128::from(days) + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i128::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60,
    )
}

pub fn deletion_notice(public_url: &str, due_at: u64) -> MailMessage {
    let due = format_utc(due_at);
    MailMessage {
        subject: "Obsidian account deletion scheduled",
        body: format!(
            "Deletion of your Obsidian account on {public_url} was requested.\n\n\
             On {due} the account and its vault data are deleted from this server.\n\n\
             Until then, open Obsidian on any signed-in device and keep the account to \
             stop the deletion. If you did not ask for this, keep the account and change \
             your password.\n"
        ),
    }
}

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Mailer {
    pub fn new(config: &SmtpConfig) -> Result<Self, MailError> {
        let builder = match (config.require_tls, config.port) {
            (true, IMPLICIT_TLS_PORT) => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)?,
            (true, _) => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)?,
            (false, _) => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host),
        }
        .port(config.port);
        let builder = match &config.credentials {
            Some((username, password)) => {
                builder.credentials(Credentials::new(username.clone(), password.clone()))
            }
            None => builder,
        };
        Ok(Self {
            transport: builder.build(),
            from: config.from.parse()?,
        })
    }

    pub async fn send(&self, to: &str, subject: &str, body: String) -> Result<(), MailError> {
        let message = Message::builder()
            .from(self.from.clone())
            .to(to.parse()?)
            .subject(subject)
            .body(body)?;
        self.transport.send(message).await?;
        Ok(())
    }

    pub async fn send_emergency_notice(
        &self,
        to: &str,
        public_url: &str,
        notice: EmergencyNotice,
    ) -> Result<(), MailError> {
        let message = notice.render(public_url);
        self.send(to, message.subject, message.body).await
    }

    pub async fn send_deletion_notice(
        &self,
        to: &str,
        public_url: &str,
        due_at: u64,
    ) -> Result<(), MailError> {
        let message = deletion_notice(public_url, due_at);
        self.send(to, message.subject, message.body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_formats_exact_units() {
        assert_eq!(format_duration(0), "0 seconds");
        assert_eq!(format_duration(1), "1 second");
        assert_eq!(format_duration(60), "1 minute");
        assert_eq!(format_duration(3_600), "1 hour");
        assert_eq!(format_duration(86_400), "1 day");
        assert_eq!(format_duration(7 * 86_400), "7 days");
        assert_eq!(
            format_duration(86_400 + 2 * 3_600 + 3 * 60 + 4),
            "1 day, 2 hours, 3 minutes, 4 seconds"
        );
    }

    #[test]
    fn utc_timestamps_match_known_instants() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_utc(1_764_374_400), "2025-11-29 00:00:00 UTC");
        assert_eq!(format_utc(1_798_761_599), "2026-12-31 23:59:59 UTC");
    }

    #[test]
    fn deletion_notices_name_the_server_and_the_date() {
        let notice = deletion_notice("https://obsidian.example", 1_764_374_400);
        assert_eq!(notice.subject, "Obsidian account deletion scheduled");
        assert!(notice.body.contains("https://obsidian.example"));
        assert!(notice.body.contains("2025-11-29 00:00:00 UTC"));
        assert!(notice.body.contains("keep the account"));
    }

    #[test]
    fn emergency_notices_include_expected_details() {
        let grant_id = EmergencyGrantId([0xab; 16]);
        let grant_hex = "ab".repeat(16);
        let url = "https://obsidian.example";

        let requested = EmergencyNotice::Requested {
            grant_id,
            waiting_period_secs: 7 * 86_400,
            release_at: 1_764_374_400,
        }
        .render(url);
        assert_eq!(requested.subject, "Obsidian emergency access requested");
        assert!(requested.body.contains(url));
        assert!(requested.body.contains(&grant_hex));
        assert!(requested.body.contains("7 days"));
        assert!(requested.body.contains("2025-11-29 00:00:00 UTC"));
        assert!(requested.body.contains("deny"));

        let denied = EmergencyNotice::Denied { grant_id }.render(url);
        assert_eq!(denied.subject, "Obsidian emergency access denied");
        assert!(denied.body.contains(url));
        assert!(denied.body.contains(&grant_hex));

        let revoked = EmergencyNotice::Revoked { grant_id }.render(url);
        assert_eq!(revoked.subject, "Obsidian emergency grant revoked");
        assert!(revoked.body.contains(url));
        assert!(revoked.body.contains(&grant_hex));

        let released = EmergencyNotice::Released { grant_id }.render(url);
        assert_eq!(released.subject, "Obsidian emergency access released");
        assert!(released.body.contains(url));
        assert!(released.body.contains(&grant_hex));
        assert!(released.body.contains("does not erase"));
    }
}
