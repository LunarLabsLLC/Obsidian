use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use obsidian_sync::cbor::{decode_canonical, encode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::error::ApiError;

pub const CBOR_MEDIA_TYPE: &str = "application/cbor";
pub const MAX_BODY_LEN: usize = 64 * 1024;

pub struct Cbor<T>(pub T);

impl<T, S> FromRequest<S> for Cbor<T>
where
    T: Serialize + DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        if request
            .headers()
            .get(CONTENT_TYPE)
            .map(|value| value.as_bytes())
            != Some(CBOR_MEDIA_TYPE.as_bytes())
        {
            return Err(ApiError::UnsupportedMediaType);
        }
        let body = Bytes::from_request(request, state)
            .await
            .map_err(|_| ApiError::Malformed)?;
        decode_canonical(&body, MAX_BODY_LEN)
            .map(Cbor)
            .map_err(|_| ApiError::Malformed)
    }
}

impl<T: Serialize> IntoResponse for Cbor<T> {
    fn into_response(self) -> Response {
        ([(CONTENT_TYPE, CBOR_MEDIA_TYPE)], encode(&self.0)).into_response()
    }
}
