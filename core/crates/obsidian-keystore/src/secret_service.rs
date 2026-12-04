use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::{Keystore, Location};

const STORE_TIMEOUT: Duration = Duration::from_secs(30);
const LOAD_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SecretService {
    store: String,
    location: Location,
}

impl SecretService {
    pub fn new(dir: &Path) -> Self {
        Self {
            store: dir.to_string_lossy().into_owned(),
            location: if oo7::ashpd::is_sandboxed() {
                Location::SecretPortal
            } else {
                Location::SecretService
            },
        }
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([
            ("application", "gg.scala.obsidian"),
            ("purpose", "secret-key"),
            ("store", self.store.as_str()),
        ])
    }

    async fn keyring(&self) -> Option<oo7::Keyring> {
        let keyring = match self.location {
            Location::SecretPortal => oo7::Keyring::sandboxed().await,
            _ => oo7::Keyring::host().await,
        }
        .ok()?;
        keyring.unlock().await.ok()?;
        Some(keyring)
    }
}

fn within<T: Send>(limit: Duration, work: impl Future<Output = Option<T>> + Send) -> Option<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?
                    .block_on(async { tokio::time::timeout(limit, work).await.ok()? })
            })
            .join()
            .ok()?
    })
}

impl Keystore for SecretService {
    fn location(&self) -> Location {
        self.location
    }

    fn put(&self, secret: &str) -> bool {
        within(STORE_TIMEOUT, async {
            self.keyring()
                .await?
                .create_item(
                    "Obsidian Secret Key",
                    &self.attributes(),
                    secret.as_bytes(),
                    true,
                )
                .await
                .ok()
        })
        .is_some()
    }

    fn get(&self) -> Option<Zeroizing<String>> {
        within(LOAD_TIMEOUT, async {
            let items = self
                .keyring()
                .await?
                .search_items(&self.attributes())
                .await
                .ok()?;
            let secret = Zeroizing::new(items.first()?.secret().await.ok()?.to_vec());
            std::str::from_utf8(&secret)
                .ok()
                .map(|text| Zeroizing::new(text.to_owned()))
        })
    }

    fn delete(&self) -> bool {
        within(STORE_TIMEOUT, async {
            self.keyring().await?.delete(&self.attributes()).await.ok()
        })
        .is_some()
    }
}
