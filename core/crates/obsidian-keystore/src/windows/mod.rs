#[allow(unsafe_code)]
pub mod acl;
mod dpapi;
#[allow(unsafe_code)]
pub(crate) mod legacy_file;

use std::time::Duration;

use ::windows::Storage::Streams::{DataReader, IBuffer};

use crate::protected::Protector;

const SEAL_TIMEOUT: Duration = Duration::from_secs(30);
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn protector() -> Box<dyn Protector> {
    Box::new(dpapi::Dpapi)
}

fn within<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(work()));
    receiver.recv_timeout(limit).ok()?
}

fn buffer_bytes(buffer: &IBuffer) -> Option<Vec<u8>> {
    let reader = DataReader::FromBuffer(buffer).ok()?;
    let mut bytes = vec![0; buffer.Length().ok()? as usize];
    reader.ReadBytes(&mut bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::protected::Protected;
    use crate::{Location, SecretKeyStore};

    const KEY: &str = "S1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH";

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("obsidian-windows-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn store(&self) -> SecretKeyStore {
            SecretKeyStore::new(
                self.0.join("secret-key"),
                Some(Box::new(Protected::new(self.sealed(), super::protector()))),
            )
        }

        fn sealed(&self) -> PathBuf {
            self.0.join("secret-key-protected")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn windows_data_protection_seals_the_secret_key_for_this_user_account() {
        let scratch = Scratch::new("dpapi");
        let store = scratch.store();
        store.save(KEY).unwrap();
        assert!(!store.file().exists());
        assert_eq!(store.location(), Location::Dpapi);
        let sealed = std::fs::read(scratch.sealed()).unwrap();
        assert!(sealed.starts_with(b"dpapi\n"));
        super::acl::assert_current_user_dacl(&scratch.sealed());
        assert!(!sealed.windows(KEY.len()).any(|at| at == KEY.as_bytes()));
        let (text, location) = store.load().unwrap();
        assert_eq!(text.trim(), KEY);
        assert_eq!(location, Location::Dpapi);
        store.forget().unwrap();
        assert!(store.load().is_none());
        assert!(!scratch.sealed().exists());
    }

    #[test]
    fn a_flipped_byte_in_the_sealed_secret_key_opens_nothing() {
        let scratch = Scratch::new("flipped");
        let store = scratch.store();
        store.save(KEY).unwrap();
        let sealed = std::fs::read(scratch.sealed()).unwrap();
        let header = sealed.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        for at in [header + (sealed.len() - header) / 2, sealed.len() - 1] {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            std::fs::write(scratch.sealed(), &damaged).unwrap();
            assert!(store.load().is_none(), "byte {at}");
        }
        std::fs::write(scratch.sealed(), &sealed).unwrap();
        assert_eq!(store.load().unwrap().0.trim(), KEY);
    }

    #[test]
    fn a_legacy_secret_key_migrates_to_windows_data_protection() {
        let scratch = Scratch::new("legacy");
        let store = scratch.store();
        std::fs::write(store.file(), KEY).unwrap();
        let (text, location) = store.load().unwrap();
        assert!(text.as_str() == KEY);
        assert_eq!(location, Location::Dpapi);
        assert!(!store.file().exists());
        assert!(store.load().is_some_and(|(text, _)| text.as_str() == KEY));
    }
}
