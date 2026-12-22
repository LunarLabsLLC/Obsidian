use obsidian_vault::{BackupProtection, VaultError};

use crate::error::{AppError, AppResult};
use crate::vault::Session;

impl Session {
    pub fn backup(&self) -> AppResult<(Vec<u8>, Option<String>)> {
        self.with(|open| {
            open.store
                .require_confirmed_recovery_key()
                .map_err(refusal)?;
            let bytes = open
                .store
                .create_backup(BackupProtection::RecoveryKey, None)
                .map_err(refusal)?;
            let kit_id = open
                .store
                .recovery_target()
                .map(|(_, id)| data_encoding::HEXLOWER.encode(id.as_bytes()));
            Ok((bytes, kit_id))
        })
    }
}

fn refusal(error: VaultError) -> AppError {
    match error {
        VaultError::RecoveryKeyUnconfirmed | VaultError::RecoveryKeyPending => {
            AppError::RecoveryKeyUnconfirmed
        }
        VaultError::RecoveryKeyUnconfirmedElsewhere => AppError::RecoveryKeyUnconfirmedElsewhere,
        VaultError::NoRecoveryKey => AppError::NoRecoveryKey,
        other => other.into(),
    }
}

pub(crate) fn suggested_file_name() -> String {
    let (year, month, day) = local_date().unwrap_or_else(utc_date);
    format!("obsidian-backup-{year:04}-{month:02}-{day:02}.obsidian")
}

#[cfg(target_os = "linux")]
fn local_date() -> Option<(i32, u32, u32)> {
    let now = glib::DateTime::now_local().ok()?;
    date_parts(now.year(), now.month(), now.day_of_month())
}

#[cfg(target_os = "macos")]
fn local_date() -> Option<(i32, u32, u32)> {
    let gregorian = objc2_foundation::NSString::from_str("gregorian");
    let calendar = objc2_foundation::NSCalendar::calendarWithIdentifier(&gregorian)?;
    let parts = calendar.components_fromDate(
        objc2_foundation::NSCalendarUnit::Year
            | objc2_foundation::NSCalendarUnit::Month
            | objc2_foundation::NSCalendarUnit::Day,
        &objc2_foundation::NSDate::date(),
    );
    date_parts(
        i32::try_from(parts.year()).ok()?,
        i32::try_from(parts.month()).ok()?,
        i32::try_from(parts.day()).ok()?,
    )
}

#[cfg(windows)]
fn local_date() -> Option<(i32, u32, u32)> {
    let calendar = ::windows::Globalization::Calendar::new().ok()?;
    let gregorian = ::windows::Globalization::CalendarIdentifiers::Gregorian().ok()?;
    calendar.ChangeCalendarSystem(&gregorian).ok()?;
    date_parts(
        calendar.Year().ok()?,
        calendar.Month().ok()?,
        calendar.Day().ok()?,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_date() -> Option<(i32, u32, u32)> {
    None
}

fn date_parts(year: i32, month: i32, day: i32) -> Option<(i32, u32, u32)> {
    let month = u32::try_from(month).ok()?;
    let day = u32::try_from(day).ok()?;
    if (1..=12).contains(&month) && (1..=31).contains(&day) {
        Some((year, month, day))
    } else {
        None
    }
}

fn utc_date() -> (i32, u32, u32) {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    utc_date_at(unix)
}

fn utc_date_at(unix: u64) -> (i32, u32, u32) {
    let days = unix / 86_400;
    let shifted = days as i64 + 719_468;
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
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (
        i32::try_from(year).unwrap_or(0),
        u32::try_from(month).unwrap_or(0),
        u32::try_from(day).unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use obsidian_crypto::RecoveryKey;
    use obsidian_vault::VaultError;

    use crate::error::AppError;
    use crate::vault::items::tests::add_login;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[test]
    fn a_backup_waits_for_the_confirmed_kit_and_opens_with_its_recovery_key() {
        let scratch = Scratch::new("backup");
        let kit = scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        add_login(&scratch.session, "Example Travel");
        assert_eq!(
            scratch.session.backup(),
            Err(AppError::RecoveryKeyUnconfirmed)
        );
        scratch.session.confirm_kit(false).unwrap();
        let (bytes, _) = scratch.session.backup().unwrap();
        let recovery_key = RecoveryKey::parse(&kit.recovery_key).unwrap();
        let (contents, _) = obsidian_vault::open_backup(&bytes, &recovery_key).unwrap();
        assert_eq!(contents.vaults().len(), 1);
    }

    #[test]
    fn a_locked_vault_makes_no_backup() {
        let scratch = Scratch::new("backup-locked");
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();
        scratch.session.lock();
        assert_eq!(scratch.session.backup(), Err(AppError::Locked));
    }

    #[test]
    fn recovery_key_refusals_keep_their_own_codes() {
        for (error, code) in [
            (VaultError::RecoveryKeyPending, "recovery-key-unconfirmed"),
            (
                VaultError::RecoveryKeyUnconfirmedElsewhere,
                "recovery-key-unconfirmed-elsewhere",
            ),
            (VaultError::NoRecoveryKey, "no-recovery-key"),
            (VaultError::Storage, "failed"),
        ] {
            let sent = serde_json::to_value(super::refusal(error)).unwrap();
            assert_eq!(sent["code"], code);
        }
    }

    #[test]
    fn a_backup_name_is_one_file_dated_for_this_machine() {
        let name = super::suggested_file_name();
        assert_eq!(
            std::path::Path::new(&name)
                .file_name()
                .and_then(|file| file.to_str()),
            Some(name.as_str())
        );
        let (year, month, day) = super::local_date().unwrap_or_else(super::utc_date);
        assert_eq!(
            name,
            format!("obsidian-backup-{year:04}-{month:02}-{day:02}.obsidian")
        );
    }

    #[test]
    fn utc_dates_match_known_instants() {
        assert_eq!(super::utc_date_at(0), (1970, 1, 1));
        assert_eq!(super::utc_date_at(951_782_400), (2000, 2, 29));
        assert_eq!(super::utc_date_at(1_764_374_400), (2025, 11, 29));
        assert_eq!(super::utc_date_at(1_798_761_599), (2026, 12, 31));
    }
}
