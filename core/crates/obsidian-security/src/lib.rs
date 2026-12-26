mod audit;
mod breach;
pub mod dismiss;

pub use audit::{
    Audit, SCORED_FIELDS, Scores, WEAK_BELOW_SCORE, Weak, audit, audit_with, password, reused,
    user_inputs,
};
pub use breach::{
    BreachCheck, Breached, HIBP_RANGE_SOURCE, MAX_RANGE_RESPONSE_LEN, PADDING_HEADER, PREFIX_LEN,
    range_url, validate_range,
};
pub use dismiss::{Check, Dismissal, FINGERPRINT_LEN, fingerprint};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecurityError {
    #[error("the system random number generator failed")]
    Random,
    #[error("the breach source sent a malformed range")]
    MalformedRange,
    #[error("no password was queried with this hash prefix")]
    UnknownPrefix,
}
