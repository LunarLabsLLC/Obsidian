use obsidian_otp::{
    Algorithm, Digits, MAX_TEXT_LEN, OtpKind, OtpUri, Period, Secret, UriError, is_invisible,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::{Candidate, Format, Import, ImportError, MAX_ITEMS, SkipReason, Skipped, Warning};

const OTPAUTH: &str = "otpauth://";
const STEAM: &str = "steam://";

#[derive(Default, Clone, Copy)]
pub(crate) struct Names<'a> {
    pub issuer: Option<&'a str>,
    pub account: Option<&'a str>,
    pub placeholder_account: Option<&'a str>,
}

#[derive(Default)]
pub(crate) struct Collector {
    candidates: Vec<Candidate>,
    skipped: Vec<Skipped>,
    without_otp: u32,
}

impl Collector {
    pub fn add(&mut self, totp: &str, names: Names<'_>) -> Result<(), ImportError> {
        let totp = totp.trim();
        if totp.is_empty() {
            return Ok(());
        }
        let issuer = names.issuer.and_then(clean);
        let account = names.account.and_then(clean);
        let source_name = issuer.clone().or_else(|| account.clone());
        let result = if has_prefix(totp, STEAM) {
            Err(SkipReason::SteamUnsupported)
        } else if has_prefix(totp, OTPAUTH) {
            from_uri(totp, issuer, account, names.placeholder_account)
        } else {
            from_secret(totp, issuer, account)
        };
        match result {
            Ok(otp) => {
                self.ensure_room()?;
                let warnings = match otp.kind() {
                    OtpKind::Hotp { .. } => vec![Warning::HotpCounterMayBeBehind],
                    OtpKind::Totp { .. } => Vec::new(),
                };
                self.candidates.push(Candidate {
                    otp,
                    source_name,
                    warnings,
                });
                Ok(())
            }
            Err(reason) => self.skip(source_name, reason),
        }
    }

    pub fn skip(
        &mut self,
        source_name: Option<String>,
        reason: SkipReason,
    ) -> Result<(), ImportError> {
        self.ensure_room()?;
        self.skipped.push(Skipped {
            source_name: source_name.as_deref().and_then(clean),
            reason,
        });
        Ok(())
    }

    pub fn note_without_otp(&mut self) {
        self.without_otp = self.without_otp.saturating_add(1);
    }

    pub fn finish(self, format: Format) -> Import {
        Import {
            format,
            candidates: self.candidates,
            skipped: self.skipped,
            without_otp: self.without_otp,
        }
    }

    fn ensure_room(&self) -> Result<(), ImportError> {
        if self.candidates.len() + self.skipped.len() >= MAX_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        Ok(())
    }
}

fn from_uri(
    totp: &str,
    issuer: Option<String>,
    account: Option<String>,
    placeholder: Option<&str>,
) -> Result<OtpUri, SkipReason> {
    let uri = form_spaces(totp);
    let otp = match OtpUri::parse(&uri) {
        Err(UriError::MissingAccount) => {
            let fallback = account.as_deref().or(issuer.as_deref());
            let fallback = fallback.ok_or(SkipReason::MissingName)?;
            OtpUri::parse(&relabel(&uri, fallback)).map_err(SkipReason::InvalidOtp)?
        }
        parsed => parsed.map_err(SkipReason::InvalidOtp)?,
    };
    let replace_account = placeholder.is_some_and(|placeholder| otp.account() == placeholder);
    if otp.issuer().is_some() && !replace_account {
        return Ok(otp);
    }
    let new_account = match (replace_account, &account) {
        (true, Some(account)) => account.clone(),
        _ => otp.account().to_owned(),
    };
    let new_issuer = otp.issuer().map(str::to_owned).or(issuer);
    rebuild(&otp, new_issuer, new_account)
}

fn from_secret(
    totp: &str,
    issuer: Option<String>,
    account: Option<String>,
) -> Result<OtpUri, SkipReason> {
    let mut compact = Zeroizing::new(String::with_capacity(totp.len()));
    compact.extend(
        totp.chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-'),
    );
    let secret = Secret::from_base32(&compact)
        .map_err(|_| SkipReason::InvalidOtp(UriError::InvalidSecret))?;
    let account = account
        .or_else(|| issuer.clone())
        .ok_or(SkipReason::MissingName)?;
    let issuer = issuer.filter(|issuer| *issuer != account);
    OtpUri::new(
        OtpKind::Totp {
            period: Period::DEFAULT,
        },
        secret,
        Algorithm::Sha1,
        Digits::DEFAULT,
        issuer,
        account,
    )
    .map_err(SkipReason::InvalidOtp)
}

fn rebuild(otp: &OtpUri, issuer: Option<String>, account: String) -> Result<OtpUri, SkipReason> {
    let secret = Secret::from_bytes(otp.secret().expose().to_vec())
        .map_err(|_| SkipReason::InvalidOtp(UriError::InvalidSecret))?;
    let issuer = issuer.filter(|issuer| *issuer != account);
    OtpUri::new(
        otp.kind(),
        secret,
        otp.algorithm(),
        otp.digits(),
        issuer,
        account,
    )
    .map_err(SkipReason::InvalidOtp)
}

fn form_spaces(uri: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(uri.len() * 3));
    match uri.split_once('?') {
        Some((path, query)) => {
            normalized.push_str(path);
            normalized.push('?');
            for symbol in query.chars() {
                match symbol {
                    '+' => normalized.push_str("%20"),
                    other => normalized.push(other),
                }
            }
        }
        None => normalized.push_str(uri),
    }
    normalized
}

fn relabel(uri: &str, account: &str) -> Zeroizing<String> {
    let rest = &uri[OTPAUTH.len()..];
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let kind = path.split_once('/').map_or(path, |(kind, _)| kind);
    let mut relabeled = Zeroizing::new(String::with_capacity(uri.len() + account.len() * 3));
    relabeled.push_str(OTPAUTH);
    relabeled.push_str(kind);
    relabeled.push('/');
    relabeled.extend(utf8_percent_encode(account, NON_ALPHANUMERIC));
    relabeled.push('?');
    relabeled.push_str(query);
    relabeled
}

fn has_prefix(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(crate) fn clean(text: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(text.len().min(MAX_TEXT_LEN));
    for symbol in text.trim().chars() {
        let symbol = match symbol {
            ':' => ' ',
            symbol if symbol.is_control() || is_invisible(symbol) => continue,
            symbol => symbol,
        };
        if cleaned.len() + symbol.len_utf8() > MAX_TEXT_LEN {
            break;
        }
        cleaned.push(symbol);
    }
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn collect(totp: &str, names: Names<'_>) -> Import {
        let mut collector = Collector::default();
        collector.add(totp, names).unwrap();
        collector.finish(Format::BitwardenJson)
    }

    fn names<'a>(issuer: Option<&'a str>, account: Option<&'a str>) -> Names<'a> {
        Names {
            issuer,
            account,
            placeholder_account: None,
        }
    }

    #[test]
    fn plus_in_the_query_is_a_form_encoded_space() {
        let import = collect(
            &format!("otpauth://totp/carol?secret={SECRET}&issuer=Some+Service"),
            names(None, None),
        );
        assert_eq!(import.candidates[0].otp.issuer(), Some("Some Service"));
    }

    #[test]
    fn an_empty_label_falls_back_to_the_item_names() {
        let import = collect(
            &format!("otpauth://totp/?secret={SECRET}"),
            names(Some("Example"), Some("erin")),
        );
        let otp = &import.candidates[0].otp;
        assert_eq!(otp.account(), "erin");
        assert_eq!(otp.issuer(), Some("Example"));
        let nameless = collect(
            &format!("otpauth://totp/?secret={SECRET}"),
            names(None, None),
        );
        assert_eq!(nameless.skipped[0].reason, SkipReason::MissingName);
    }

    #[test]
    fn a_bare_secret_tolerates_spaces_dashes_and_lowercase() {
        let import = collect(
            "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
            names(Some("Site"), None),
        );
        let otp = &import.candidates[0].otp;
        assert_eq!(otp.secret().expose(), b"12345678901234567890");
        assert_eq!(otp.account(), "Site");
        assert_eq!(otp.issuer(), None);
    }

    #[test]
    fn steam_hotp_and_broken_secrets_are_reported() {
        assert_eq!(
            collect(&format!("STEAM://{SECRET}"), names(Some("Steam"), None)).skipped[0].reason,
            SkipReason::SteamUnsupported
        );
        let hotp = collect(
            &format!("otpauth://hotp/x?secret={SECRET}&counter=7"),
            names(None, None),
        );
        assert_eq!(
            hotp.candidates[0].warnings,
            [Warning::HotpCounterMayBeBehind]
        );
        assert_eq!(
            collect("not a secret!", names(Some("Site"), None)).skipped[0].reason,
            SkipReason::InvalidOtp(UriError::InvalidSecret)
        );
    }

    #[test]
    fn a_placeholder_account_is_replaced_by_the_item_account() {
        let import = collect(
            &format!("otpauth://totp/Site:Proton%20Pass?issuer=Site&secret={SECRET}"),
            Names {
                issuer: Some("Site"),
                account: Some("pat@example.com"),
                placeholder_account: Some("Proton Pass"),
            },
        );
        assert_eq!(import.candidates[0].otp.account(), "pat@example.com");
        assert_eq!(import.candidates[0].otp.issuer(), Some("Site"));
    }

    #[test]
    fn names_are_cleaned_to_valid_text() {
        assert_eq!(
            clean("  Work: GitHub\u{200B} "),
            Some("Work  GitHub".to_owned())
        );
        assert_eq!(clean(" \u{200B} "), None);
        assert_eq!(clean(&"é".repeat(400)).unwrap().len(), MAX_TEXT_LEN);
    }

    #[test]
    fn the_item_cap_holds() {
        let mut collector = Collector::default();
        for _ in 0..MAX_ITEMS {
            collector.add("steam://X", names(None, None)).unwrap();
        }
        assert_eq!(
            collector.add("steam://X", names(None, None)),
            Err(ImportError::TooManyItems)
        );
    }
}
