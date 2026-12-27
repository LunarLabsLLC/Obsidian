use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use obsidian_sync::link::LinkEnd;
use obsidian_sync::{HeadRef, SyncError, SyncErrorBody, SyncErrorCode};
use obsidian_vault::VaultError;
use obsidian_vault::relay::RelayError;

use crate::api::cbor::CBOR_MEDIA_TYPE;
use crate::api::error::ApiError;
use crate::auth::proof::ProofRejected;
use crate::store::sync::RegistryError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFailure {
    pub status: StatusCode,
    pub code: SyncErrorCode,
    pub head: Option<HeadRef>,
    pub retry_after: Option<u64>,
}

impl SyncFailure {
    const fn new(status: StatusCode, code: SyncErrorCode) -> Self {
        Self {
            status,
            code,
            head: None,
            retry_after: None,
        }
    }

    pub const fn invalid() -> Self {
        Self::new(StatusCode::BAD_REQUEST, SyncErrorCode::InvalidRequest)
    }

    pub const fn proof() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, SyncErrorCode::Proof)
    }

    pub const fn account_gone() -> Self {
        Self::new(StatusCode::GONE, SyncErrorCode::AccountGone)
    }

    pub const fn account_blocked() -> Self {
        Self::new(StatusCode::FORBIDDEN, SyncErrorCode::AccountBlocked)
    }

    pub const fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, SyncErrorCode::NotFound)
    }

    pub const fn conflict() -> Self {
        Self::new(StatusCode::CONFLICT, SyncErrorCode::Conflict)
    }

    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            SyncErrorCode::Other("forbidden".to_owned()),
        )
    }

    pub const fn unsupported() -> Self {
        Self::new(StatusCode::FORBIDDEN, SyncErrorCode::Unsupported)
    }

    pub const fn too_large() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, SyncErrorCode::TooLarge)
    }

    pub const fn quota_exceeded() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, SyncErrorCode::QuotaExceeded)
    }

    pub const fn plan_limit_aliases() -> Self {
        Self::new(StatusCode::FORBIDDEN, SyncErrorCode::PlanLimitAliases)
    }

    pub const fn plan_limit_attachment_total() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            SyncErrorCode::PlanLimitAttachmentTotal,
        )
    }

    pub const fn plan_limit_attachment_file() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            SyncErrorCode::PlanLimitAttachmentFile,
        )
    }

    pub const fn plan_limit_team_hosting() -> Self {
        Self::new(StatusCode::FORBIDDEN, SyncErrorCode::PlanLimitTeamHosting)
    }

    pub const fn rate_limited() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, SyncErrorCode::RateLimited)
    }

    pub const fn head_moved(seq: u64, hash: [u8; 32]) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: SyncErrorCode::HeadMoved,
            head: Some(HeadRef { seq, hash }),
            retry_after: None,
        }
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            SyncErrorCode::Other("internal".to_owned()),
        )
    }

    pub fn busy() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            SyncErrorCode::Other("busy".to_owned()),
        )
    }

    pub fn gone(end: LinkEnd) -> Self {
        let code = match end {
            LinkEnd::Expired => "link-expired",
            LinkEnd::Revoked => "link-revoked",
            LinkEnd::UsedUp => "link-used-up",
        };
        Self::new(StatusCode::GONE, SyncErrorCode::Other(code.to_owned()))
    }

    pub fn service_grant_ended(revoked: bool) -> Self {
        let code = if revoked {
            "service-grant-revoked"
        } else {
            "service-grant-expired"
        };
        Self::new(StatusCode::GONE, SyncErrorCode::Other(code.to_owned()))
    }

    pub fn wrong_passcode() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            SyncErrorCode::Other("wrong-passcode".to_owned()),
        )
    }

    pub fn unsupported_media_type() -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            SyncErrorCode::Other("unsupported-media-type".to_owned()),
        )
    }
}

impl IntoResponse for SyncFailure {
    fn into_response(self) -> Response {
        let body = SyncErrorBody {
            error: self.code,
            head: self.head,
            retry_after: self.retry_after,
        }
        .to_cbor()
        .unwrap_or_default();
        (self.status, [(CONTENT_TYPE, CBOR_MEDIA_TYPE)], body).into_response()
    }
}

impl From<sqlx::Error> for SyncFailure {
    fn from(error: sqlx::Error) -> Self {
        match ApiError::from(error) {
            ApiError::AccountBlocked => Self::account_blocked(),
            ApiError::Busy => Self::busy(),
            _ => Self::internal(),
        }
    }
}

impl From<ApiError> for SyncFailure {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::AccountBlocked => Self::account_blocked(),
            ApiError::Busy => Self::busy(),
            ApiError::RateLimited => Self::rate_limited(),
            ApiError::Maintenance => {
                Self::new(StatusCode::SERVICE_UNAVAILABLE, SyncErrorCode::Maintenance)
            }
            ApiError::Malformed | ApiError::InvalidRequest => Self::invalid(),
            ApiError::Unauthorized | ApiError::TicketInvalid => Self::new(
                error.status(),
                SyncErrorCode::Other(error.code().to_owned()),
            ),
            _ => Self::internal(),
        }
    }
}

impl From<obsidian_crypto::CryptoError> for SyncFailure {
    fn from(error: obsidian_crypto::CryptoError) -> Self {
        let _ = ApiError::from(error);
        Self::internal()
    }
}

impl From<SyncError> for SyncFailure {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::TooLarge | SyncError::Vault(VaultError::TooLarge) => Self::too_large(),
            _ => Self::invalid(),
        }
    }
}

impl From<VaultError> for SyncFailure {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::TooLarge => Self::too_large(),
            VaultError::NotFound => Self::not_found(),
            VaultError::OrganisationVault => Self::unsupported(),
            _ => Self::invalid(),
        }
    }
}

impl From<RelayError> for SyncFailure {
    fn from(error: RelayError) -> Self {
        match error {
            RelayError::HeadMoved => Self::conflict(),
            RelayError::EpochRequired => {
                Self::new(StatusCode::CONFLICT, SyncErrorCode::EpochRequired)
            }
            RelayError::Unsupported => Self::unsupported(),
            RelayError::Invalid(error) => error.into(),
        }
    }
}

impl From<RegistryError> for SyncFailure {
    fn from(error: RegistryError) -> Self {
        match error {
            RegistryError::Full => Self::too_large(),
            RegistryError::Database(error) => error.into(),
        }
    }
}

impl From<ProofRejected> for SyncFailure {
    fn from(rejected: ProofRejected) -> Self {
        match rejected {
            ProofRejected::Unauthorized => Self::proof(),
            ProofRejected::TooLarge => Self::too_large(),
            ProofRejected::RateLimited => Self::rate_limited(),
            ProofRejected::Busy => Self::busy(),
            ProofRejected::Database(error) => error.into(),
        }
    }
}
