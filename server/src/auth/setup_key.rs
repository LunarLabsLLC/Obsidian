use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use obsidian_account::OpaqueServer;
use zeroize::Zeroizing;

use crate::state::StartError;

pub fn load_or_create(path: &Path) -> Result<OpaqueServer, StartError> {
    let fail = |reason: String| StartError::SetupKey(path.display().to_string(), reason);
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
            OpaqueServer::from_bytes(&bytes)
                .map_err(|_| fail("not a valid OPAQUE server setup".to_owned()))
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
            let setup = OpaqueServer::generate();
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|error| fail(error.to_string()))?;
            file.write_all(&setup.to_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| fail(error.to_string()))?;
            tracing::info!("generated a new OPAQUE server setup");
            Ok(setup)
        }
        Err(error) => Err(fail(error.to_string())),
    }
}
