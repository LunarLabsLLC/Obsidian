use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use obsidian_account::OpaqueServer;
use obsidian_crypto::{SigningKey, SymmetricKey, random_bytes};
use zeroize::Zeroizing;

use crate::state::StartError;

pub fn load_or_create(path: &Path) -> Result<OpaqueServer, StartError> {
    let bytes = load_or_create_file(path, "OPAQUE server setup", || {
        Ok(OpaqueServer::generate().to_bytes().to_vec())
    })?;
    opaque_setup(path, &bytes)
}

pub fn load_existing(path: &Path) -> Result<OpaqueServer, StartError> {
    let bytes = File::open(path)
        .map_err(|error| error.to_string())
        .and_then(read_private)
        .map_err(|reason| StartError::KeyFile(path.display().to_string(), reason))?;
    opaque_setup(path, &bytes)
}

fn opaque_setup(path: &Path, bytes: &[u8]) -> Result<OpaqueServer, StartError> {
    OpaqueServer::from_bytes(bytes).map_err(|_| {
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
    match File::open(path) {
        Ok(file) => {
            warn_if_shared_directory(path, name);
            read_private(file).map_err(fail)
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

fn read_private(mut file: File) -> Result<Zeroizing<Vec<u8>>, String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("not a regular file".to_owned());
    }
    let owner = rustix::process::geteuid().as_raw();
    if metadata.uid() != owner {
        return Err(format!(
            "owned by uid {}, not the server user {owner}",
            metadata.uid()
        ));
    }
    let mode = metadata.mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "group or others can access it (mode {:o}); run chmod 600",
            mode & 0o777
        ));
    }
    let len = usize::try_from(metadata.len()).map_err(|error| error.to_string())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(len.saturating_add(1)));
    file.read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn warn_if_shared_directory(path: &Path, name: &str) {
    let shared = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .and_then(|parent| fs::metadata(parent).ok())
        .is_some_and(|metadata| metadata.mode() & 0o022 != 0);
    if shared {
        tracing::warn!(
            key = name,
            "the key file directory is writable by group or others"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_check_and_the_read_use_the_same_opened_file() {
        let seed: [u8; 8] = random_bytes().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "obsidian-key-{}",
            data_encoding::HEXLOWER.encode(&seed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        let swap = dir.join("swap");

        write(&key, b"private", 0o600);
        let opened = File::open(&key).unwrap();
        write(&swap, b"swapped", 0o644);
        fs::rename(&swap, &key).unwrap();
        assert_eq!(read_private(opened).unwrap().as_slice(), b"private");

        let opened = File::open(&key).unwrap();
        write(&swap, b"private", 0o600);
        fs::rename(&swap, &key).unwrap();
        assert!(read_private(opened).is_err());

        assert!(read_private(File::open(&dir).unwrap()).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
