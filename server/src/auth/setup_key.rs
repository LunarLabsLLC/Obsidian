use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use obsidian_account::OpaqueServer;
use obsidian_crypto::{SigningKey, SymmetricKey, random_bytes};
use zeroize::Zeroizing;

use crate::state::StartError;

pub fn load_or_create(path: &Path) -> Result<OpaqueServer, StartError> {
    let bytes = load_or_create_file(path, "OPAQUE server setup", || {
        Ok(OpaqueServer::generate().to_bytes().to_vec())
    })?;
    OpaqueServer::from_bytes(&bytes).map_err(|_| {
        StartError::KeyFile(
            path.display().to_string(),
            "not a valid OPAQUE server setup".to_owned(),
        )
    })
}

pub fn load_or_create_receipt_key(path: &Path) -> Result<SigningKey, StartError> {
    let bytes = load_or_create_file(path, "receipt signing key", || {
        random_bytes::<32>()
            .map(|seed| seed.to_vec())
            .map_err(|error| error.to_string())
    })?;
    let seed = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        StartError::KeyFile(
            path.display().to_string(),
            "not a 32-byte Ed25519 seed".to_owned(),
        )
    })?;
    Ok(SigningKey::from_seed(SymmetricKey::from_bytes(seed)))
}

fn load_or_create_file(
    path: &Path,
    name: &str,
    generate: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Zeroizing<Vec<u8>>, StartError> {
    let fail = |reason: String| StartError::KeyFile(path.display().to_string(), reason);
    match fs::read(path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            let mode = fs::metadata(path)
                .map_err(|error| fail(error.to_string()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(fail(format!(
                    "group or others can access it (mode {:o}); run chmod 600",
                    mode & 0o777
                )));
            }
            Ok(bytes)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|error| fail(error.to_string()))?;
            }
            let bytes = Zeroizing::new(generate().map_err(fail)?);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|error| fail(error.to_string()))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|error| fail(error.to_string()))?;
            tracing::info!(key = name, "generated a new server key file");
            Ok(bytes)
        }
        Err(error) => Err(fail(error.to_string())),
    }
}
