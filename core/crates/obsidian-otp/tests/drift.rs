use obsidian_otp::{ClockOffset, DRIFT_WARNING_THRESHOLD_SECONDS};

#[test]
fn offset_is_authenticated_time_minus_local_time() {
    let ahead = ClockOffset::measure(1_000, 1_020);
    assert_eq!(ahead.offset_seconds(), 20);
    let behind = ClockOffset::measure(1_020, 1_000);
    assert_eq!(behind.offset_seconds(), -20);
}

#[test]
fn warning_starts_above_the_threshold() {
    let threshold = DRIFT_WARNING_THRESHOLD_SECONDS;
    assert!(!ClockOffset::measure(1_000, 1_000 + threshold).needs_warning());
    assert!(ClockOffset::measure(1_000, 1_000 + threshold + 1).needs_warning());
    assert!(!ClockOffset::measure(1_000 + threshold, 1_000).needs_warning());
    assert!(ClockOffset::measure(1_000 + threshold + 1, 1_000).needs_warning());
}

#[test]
fn age_is_measured_from_local_time_and_never_negative() {
    let offset = ClockOffset::measure(1_000, 1_005);
    assert_eq!(offset.measured_at(), 1_000);
    assert_eq!(offset.age_seconds(1_300), 300);
    assert_eq!(offset.age_seconds(900), 0);
}

#[test]
fn extreme_values_saturate() {
    assert_eq!(ClockOffset::measure(0, u64::MAX).offset_seconds(), i64::MAX);
    assert_eq!(ClockOffset::measure(u64::MAX, 0).offset_seconds(), i64::MIN);
}
