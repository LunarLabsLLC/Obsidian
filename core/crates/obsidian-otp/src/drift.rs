pub const DRIFT_WARNING_THRESHOLD_SECONDS: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockOffset {
    offset_seconds: i64,
    measured_at: u64,
}

impl ClockOffset {
    pub fn measure(local_unix_seconds: u64, authenticated_unix_seconds: u64) -> Self {
        let offset = i128::from(authenticated_unix_seconds) - i128::from(local_unix_seconds);
        Self {
            offset_seconds: offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
            measured_at: local_unix_seconds,
        }
    }

    pub fn offset_seconds(&self) -> i64 {
        self.offset_seconds
    }

    pub fn measured_at(&self) -> u64 {
        self.measured_at
    }

    pub fn needs_warning(&self) -> bool {
        self.offset_seconds.unsigned_abs() > DRIFT_WARNING_THRESHOLD_SECONDS
    }

    pub fn age_seconds(&self, local_unix_seconds: u64) -> u64 {
        local_unix_seconds.saturating_sub(self.measured_at)
    }
}
