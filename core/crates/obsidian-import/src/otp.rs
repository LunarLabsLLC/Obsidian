use obsidian_otp::{
    Algorithm, Digits, MAX_TEXT_LEN, OtpKind, OtpUri, Period, Secret, UriError, is_invisible,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::Zeroizing;

const OTPAUTH: &str = "otpauth://";
const STEAM: &str = "steam://";

#[derive(Default, Clone, Copy)]
pub(crate) struct Names<'a> {
    pub issuer: Option<&'a str>,
    pub account: Option<&'a str>,
    pub placeholder_account: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OtpProblem {
    Steam,
    Invalid(UriError),
}

pub(crate) fn normalize(totp: &str, names: Names<'_>) -> Result<OtpUri, OtpProblem> {
    let totp = totp.trim();
    let issuer = names.issuer.and_then(clean);
    let account = names.account.and_then(clean);
    if has_prefix(totp, STEAM) {
        Err(OtpProblem::Steam)
    } else if has_prefix(totp, OTPAUTH) {
        from_uri(totp, issuer, account, names.placeholder_account)
    } else {
        from_secret(totp, issuer, account)
    }
}

fn from_uri(
    totp: &str,
    issuer: Option<String>,
    account: Option<String>,
    placeholder: Option<&str>,
) -> Result<OtpUri, OtpProblem> {
    let uri = form_spaces(totp);
    let otp = match OtpUri::parse(&uri) {
        Err(UriError::MissingAccount) => {
            let fallback = account.as_deref().or(issuer.as_deref());
            let fallback = fallback.ok_or(OtpProblem::Invalid(UriError::MissingAccount))?;
            OtpUri::parse(&relabel(&uri, fallback)).map_err(OtpProblem::Invalid)?
        }
        parsed => parsed.map_err(OtpProblem::Invalid)?,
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
) -> Result<OtpUri, OtpProblem> {
    let mut compact = Zeroizing::new(String::with_capacity(totp.len()));
    compact.extend(
        totp.chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-'),
    );
    let secret =
        Secret::from_base32(&compact).map_err(|_| OtpProblem::Invalid(UriError::InvalidSecret))?;
    let account = account
        .or_else(|| issuer.clone())
        .ok_or(OtpProblem::Invalid(UriError::MissingAccount))?;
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
    .map_err(OtpProblem::Invalid)
}

fn rebuild(otp: &OtpUri, issuer: Option<String>, account: String) -> Result<OtpUri, OtpProblem> {
    let secret = Secret::from_bytes(otp.secret().expose().to_vec())
        .map_err(|_| OtpProblem::Invalid(UriError::InvalidSecret))?;
    let issuer = issuer.filter(|issuer| *issuer != account);
    OtpUri::new(
        otp.kind(),
        secret,
        otp.algorithm(),
        otp.digits(),
        issuer,
        account,
    )
    .map_err(OtpProblem::Invalid)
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

fn clean(text: &str) -> Option<String> {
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

    fn names<'a>(issuer: Option<&'a str>, account: Option<&'a str>) -> Names<'a> {
        Names {
            issuer,
            account,
            placeholder_account: None,
        }
    }

    #[test]
    fn plus_in_the_query_is_a_form_encoded_space() {
        let otp = normalize(
            &format!("otpauth://totp/carol?secret={SECRET}&issuer=Some+Service"),
            names(None, None),
        )
        .unwrap();
        assert_eq!(otp.issuer(), Some("Some Service"));
    }

    #[test]
    fn an_empty_label_falls_back_to_the_item_names() {
        let otp = normalize(
            &format!("otpauth://totp/?secret={SECRET}"),
            names(Some("Example"), Some("erin")),
        )
        .unwrap();
        assert_eq!(otp.account(), "erin");
        assert_eq!(otp.issuer(), Some("Example"));
        assert_eq!(
            normalize(
                &format!("otpauth://totp/?secret={SECRET}"),
                names(None, None)
            )
            .err(),
            Some(OtpProblem::Invalid(UriError::MissingAccount))
        );
    }

    #[test]
    fn a_bare_secret_tolerates_spaces_dashes_and_lowercase() {
        let otp = normalize(
            "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
            names(Some("Site"), None),
        )
        .unwrap();
        assert_eq!(otp.secret().expose(), b"12345678901234567890");
        assert_eq!(otp.account(), "Site");
        assert_eq!(otp.issuer(), None);
    }

    #[test]
    fn steam_and_broken_secrets_are_reported() {
        assert_eq!(
            normalize(&format!("STEAM://{SECRET}"), names(Some("Steam"), None)).err(),
            Some(OtpProblem::Steam)
        );
        assert_eq!(
            normalize("not a secret!", names(Some("Site"), None)).err(),
            Some(OtpProblem::Invalid(UriError::InvalidSecret))
        );
    }

    #[test]
    fn a_placeholder_account_is_replaced_by_the_item_account() {
        let otp = normalize(
            &format!("otpauth://totp/Site:Proton%20Pass?issuer=Site&secret={SECRET}"),
            Names {
                issuer: Some("Site"),
                account: Some("pat@example.com"),
                placeholder_account: Some("Proton Pass"),
            },
        )
        .unwrap();
        assert_eq!(otp.account(), "pat@example.com");
        assert_eq!(otp.issuer(), Some("Site"));
    }

    #[test]
    fn otp_labels_are_cleaned_to_valid_text() {
        assert_eq!(
            clean("  Work: GitHub\u{200B} "),
            Some("Work  GitHub".to_owned())
        );
        assert_eq!(clean(" \u{200B} "), None);
        assert_eq!(clean(&"é".repeat(400)).unwrap().len(), MAX_TEXT_LEN);
    }
}
