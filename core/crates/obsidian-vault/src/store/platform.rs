use crate::VaultError;

#[cfg(not(target_arch = "wasm32"))]
pub type Monotonic = std::time::Instant;

#[cfg(target_arch = "wasm32")]
pub type Monotonic = std::time::Duration;

pub trait ByteStore {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError>;

    fn replace(&self, bytes: &[u8]) -> Result<(), VaultError>;
}

pub trait Clock: Send + Sync {
    fn unix_millis(&self) -> Option<u64>;

    fn monotonic(&self) -> Monotonic;
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct SystemClock;

#[cfg(not(target_arch = "wasm32"))]
impl Clock for SystemClock {
    fn unix_millis(&self) -> Option<u64> {
        super::unix_now_ms().ok()
    }

    fn monotonic(&self) -> Monotonic {
        std::time::Instant::now()
    }
}
