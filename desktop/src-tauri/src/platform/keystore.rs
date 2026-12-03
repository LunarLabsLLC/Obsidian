use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use zeroize::Zeroizing;

pub const STORE_TIMEOUT: Duration = Duration::from_secs(30);
pub const LOAD_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
mod secret_service {
    use std::collections::HashMap;
    use std::time::Duration;

    use zeroize::Zeroizing;

    fn attributes(account: &str) -> HashMap<&str, &str> {
        HashMap::from([
            ("application", "gg.scala.obsidian"),
            ("purpose", "secret-key"),
            ("account", account),
        ])
    }

    async fn keyring() -> Option<oo7::Keyring> {
        let keyring = oo7::Keyring::new().await.ok()?;
        keyring.unlock().await.ok()?;
        Some(keyring)
    }

    async fn store(account: &str, secret_key: &str) -> Option<()> {
        let keyring = keyring().await?;
        keyring
            .create_item(
                "Obsidian Secret Key",
                &attributes(account),
                secret_key.as_bytes(),
                true,
            )
            .await
            .ok()
    }

    async fn load(account: &str) -> Option<Zeroizing<String>> {
        let keyring = keyring().await?;
        let items = keyring.search_items(&attributes(account)).await.ok()?;
        let secret = items.first()?.secret().await.ok()?;
        String::from_utf8(secret.to_vec()).ok().map(Zeroizing::new)
    }

    async fn forget(account: &str) -> Option<()> {
        keyring().await?.delete(&attributes(account)).await.ok()
    }

    fn within<T>(limit: Duration, work: impl Future<Output = Option<T>>) -> Option<T> {
        tauri::async_runtime::block_on(async { tokio::time::timeout(limit, work).await.ok()? })
    }

    pub fn put(account: &str, secret_key: &str, limit: Duration) -> bool {
        within(limit, store(account, secret_key)).is_some()
    }

    pub fn get(account: &str, limit: Duration) -> Option<Zeroizing<String>> {
        within(limit, load(account))
    }

    pub fn remove(account: &str, limit: Duration) {
        within(limit, forget(account));
    }
}

#[cfg(target_os = "linux")]
pub use secret_service::{get, put, remove};

#[cfg(not(target_os = "linux"))]
pub fn put(_account: &str, _secret_key: &str, _limit: Duration) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn get(_account: &str, _limit: Duration) -> Option<Zeroizing<String>> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn remove(_account: &str, _limit: Duration) {}
