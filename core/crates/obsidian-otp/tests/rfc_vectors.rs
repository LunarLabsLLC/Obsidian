use obsidian_otp::{Algorithm, Digits, Period, Secret, hotp, totp};
use serde::Deserialize;

#[derive(Deserialize)]
struct HotpVectors {
    algorithm: String,
    secret_hex: String,
    cases: Vec<HotpCase>,
}

#[derive(Deserialize)]
struct HotpCase {
    counter: u64,
    hotp_6: String,
    hotp_10: String,
}

#[derive(Deserialize)]
struct TotpVectors {
    period: u32,
    digits: u8,
    secrets_hex: std::collections::BTreeMap<String, String>,
    cases: Vec<TotpCase>,
}

#[derive(Deserialize)]
struct TotpCase {
    time: u64,
    algorithm: String,
    totp: String,
}

fn secret(hex_text: &str) -> Secret {
    Secret::from_bytes(hex::decode(hex_text).unwrap()).unwrap()
}

#[test]
fn hotp_matches_rfc4226_appendix_d() {
    let vectors: HotpVectors = serde_json::from_str(include_str!(
        "../../../../spec/vectors/otp/hotp-rfc4226.json"
    ))
    .unwrap();
    let algorithm = Algorithm::from_name(&vectors.algorithm).unwrap();
    let secret = secret(&vectors.secret_hex);
    assert_eq!(vectors.cases.len(), 10);
    for case in &vectors.cases {
        assert_eq!(
            hotp(&secret, case.counter, algorithm, Digits::new(6).unwrap()),
            case.hotp_6
        );
        assert_eq!(
            hotp(&secret, case.counter, algorithm, Digits::new(10).unwrap()),
            case.hotp_10
        );
    }
}

#[test]
fn totp_matches_rfc6238_appendix_b() {
    let vectors: TotpVectors = serde_json::from_str(include_str!(
        "../../../../spec/vectors/otp/totp-rfc6238.json"
    ))
    .unwrap();
    let period = Period::new(vectors.period).unwrap();
    let digits = Digits::new(vectors.digits).unwrap();
    assert_eq!(vectors.cases.len(), 18);
    for case in &vectors.cases {
        let secret = secret(&vectors.secrets_hex[&case.algorithm]);
        let algorithm = Algorithm::from_name(&case.algorithm).unwrap();
        assert_eq!(
            totp(&secret, case.time, period, algorithm, digits),
            case.totp,
            "time {} {}",
            case.time,
            case.algorithm
        );
    }
}

#[test]
fn totp_uses_floor_of_time_over_period() {
    let secret = secret("3132333435363738393031323334353637383930");
    let period = Period::new(30).unwrap();
    let digits = Digits::new(6).unwrap();
    for time in 30..60 {
        assert_eq!(
            totp(&secret, time, period, Algorithm::Sha1, digits),
            hotp(&secret, 1, Algorithm::Sha1, digits)
        );
    }
    assert_eq!(
        totp(&secret, 60, period, Algorithm::Sha1, digits),
        hotp(&secret, 2, Algorithm::Sha1, digits)
    );
}

#[test]
fn seconds_remaining_counts_down_to_the_period_boundary() {
    let period = Period::new(30).unwrap();
    assert_eq!(obsidian_otp::seconds_remaining(0, period), 30);
    assert_eq!(obsidian_otp::seconds_remaining(29, period), 1);
    assert_eq!(obsidian_otp::seconds_remaining(30, period), 30);
    assert_eq!(obsidian_otp::seconds_remaining(1_111_111_109, period), 1);
}

#[test]
fn parameter_ranges_are_enforced() {
    assert!(Digits::new(5).is_none());
    assert!(Digits::new(6).is_some());
    assert!(Digits::new(10).is_some());
    assert!(Digits::new(11).is_none());
    assert!(Period::new(Period::MIN - 1).is_none());
    assert!(Period::new(Period::MIN).is_some());
    assert!(Period::new(Period::MAX).is_some());
    assert!(Period::new(Period::MAX + 1).is_none());
    assert!(Secret::from_bytes(vec![0; Secret::MIN_LEN - 1]).is_err());
    assert!(Secret::from_bytes(vec![0; Secret::MIN_LEN]).is_ok());
    assert!(Secret::from_bytes(vec![0; Secret::MAX_LEN]).is_ok());
    assert!(Secret::from_bytes(vec![0; Secret::MAX_LEN + 1]).is_err());
}
