use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::cbor::Cbor;
use super::wire::ErrorBody;
use crate::store::busy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    Malformed,
    InvalidRequest,
    Unauthorized,
    SignupClosed,
    AccountBlocked,
    TicketInvalid,
    SecondFactorRequired,
    AccountExists,
    NoAccount,
    Conflict,
    NotFound,
    UnsupportedMediaType,
    RequestTimeout,
    RateLimited,
    Busy,
    Maintenance,
    Internal,
}

impl ApiError {
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Malformed | Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized | Self::TicketInvalid => StatusCode::UNAUTHORIZED,
            Self::SignupClosed | Self::AccountBlocked | Self::SecondFactorRequired => {
                StatusCode::FORBIDDEN
            }
            Self::AccountExists | Self::NoAccount | Self::Conflict => StatusCode::CONFLICT,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Busy | Self::Maintenance => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::InvalidRequest => "invalid-request",
            Self::Unauthorized => "unauthorized",
            Self::SignupClosed => "signup-closed",
            Self::AccountBlocked => "account-blocked",
            Self::TicketInvalid => "ticket-invalid",
            Self::SecondFactorRequired => "second-factor-required",
            Self::AccountExists => "account-exists",
            Self::NoAccount => "no-account",
            Self::Conflict => "conflict",
            Self::NotFound => "not-found",
            Self::UnsupportedMediaType => "unsupported-media-type",
            Self::RequestTimeout => "request-timeout",
            Self::RateLimited => "rate-limited",
            Self::Busy => "busy",
            Self::Maintenance => "maintenance",
            Self::Internal => "internal",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Cbor(ErrorBody {
            error: self.code().to_owned(),
        });
        (self.status(), body).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        let code = error
            .as_database_error()
            .and_then(|database| database.code())
            .map(|code| code.into_owned());
        if busy(&error) {
            tracing::warn!(
                sqlstate = code.as_deref().unwrap_or("none"),
                "database busy"
            );
            return Self::Busy;
        }
        tracing::error!(
            sqlstate = code.as_deref().unwrap_or("none"),
            "database operation failed"
        );
        Self::Internal
    }
}

impl From<obsidian_crypto::CryptoError> for ApiError {
    fn from(_: obsidian_crypto::CryptoError) -> Self {
        tracing::error!("random number generation failed");
        Self::Internal
    }
}

pub async fn not_found() -> ApiError {
    ApiError::NotFound
}
