use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::{Keystore, Location, remove, write_private};

pub trait Protector {
    fn location(&self) -> Location;
    fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>>;
    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

pub struct Protected {
    file: PathBuf,
    protector: Box<dyn Protector>,
}

impl Protected {
    pub fn new(file: PathBuf, protector: Box<dyn Protector>) -> Self {
        Self { file, protector }
    }

    fn stored(&self) -> Option<Vec<u8>> {
        let bytes = std::fs::read(&self.file).ok()?;
        let split = bytes.iter().position(|byte| *byte == b'\n')?;
        let named = Location::from_id(std::str::from_utf8(&bytes[..split]).ok()?)?;
        (named == self.protector.location()).then(|| bytes[split + 1..].to_vec())
    }
}

impl Keystore for Protected {
    fn location(&self) -> Location {
        self.protector.location()
    }

    fn put(&self, secret: &str) -> bool {
        let Some(sealed) = self.protector.seal(secret.as_bytes()) else {
            return false;
        };
        let opens = self
            .protector
            .open(&sealed)
            .is_some_and(|opened| opened.as_slice() == secret.as_bytes());
        opens
            && write_private(
                &self.file,
                &[self.protector.location().id().as_bytes(), b"\n", &sealed],
            )
            .is_ok()
    }

    fn get(&self) -> Option<Zeroizing<String>> {
        let plaintext = self.protector.open(&self.stored()?)?;
        Some(Zeroizing::new(
            std::str::from_utf8(&plaintext).ok()?.to_owned(),
        ))
    }

    fn delete(&self) -> bool {
        remove(&self.file).is_ok()
    }

    fn required(&self) -> bool {
        true
    }

    fn verifies(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::SecretKeyStore;

    const KEY: &str = "S1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH";
    const OTHER: &str = "S1-IIII-JJJJ-KKKK-LLLL-MMMM-NNNN-OOOO-PPPP";

    #[derive(Default)]
    struct Fake {
        refuse_to_seal: Cell<bool>,
        seal_badly: Cell<bool>,
    }

    impl Protector for Fake {
        fn location(&self) -> Location {
            Location::Dpapi
        }

        fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
            if self.refuse_to_seal.get() {
                return None;
            }
            if self.seal_badly.get() {
                return Some(b"gibberish".to_vec());
            }
            let mut sealed = Location::Dpapi.id().as_bytes().to_vec();
            sealed.extend(plaintext.iter().map(|byte| !byte));
            Some(sealed)
        }

        fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
            let plaintext = sealed.strip_prefix(Location::Dpapi.id().as_bytes())?;
            Some(Zeroizing::new(plaintext.iter().map(|byte| !byte).collect()))
        }
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("obsidian-protected-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn store(&self, protector: impl Protector + 'static) -> Protected {
            Protected::new(self.file(), Box::new(protector))
        }

        fn file(&self) -> PathBuf {
            self.0.join("secret-key-protected")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_sealed_file_names_its_protection_and_gives_the_secret_back() {
        let scratch = Scratch::new("round-trip");
        let store = scratch.store(Fake::default());
        assert_eq!(store.location(), Location::Dpapi);
        assert!(store.put(KEY));
        let bytes = std::fs::read(scratch.file()).unwrap();
        assert!(bytes.starts_with(b"dpapi\n"));
        assert!(!bytes.windows(KEY.len()).any(|at| at == KEY.as_bytes()));
        assert_eq!(store.get().unwrap().as_str(), KEY);
        assert!(store.delete());
        assert!(store.get().is_none());
        assert!(!scratch.file().exists());
    }

    #[test]
    fn a_protection_this_device_does_not_have_opens_nothing() {
        let scratch = Scratch::new("gone");
        for named in ["secret-service", "tpm-of-the-future"] {
            std::fs::write(scratch.file(), format!("{named}\nsealed elsewhere")).unwrap();
            let store = scratch.store(Fake::default());
            assert!(store.get().is_none(), "{named}");
            assert_eq!(store.location(), Location::Dpapi);
        }
        let store = scratch.store(Fake::default());
        assert!(store.put(KEY));
        assert_eq!(store.get().unwrap().as_str(), KEY);
    }

    #[test]
    fn a_file_without_a_name_or_with_an_unknown_one_opens_nothing() {
        let scratch = Scratch::new("damaged");
        let store = scratch.store(Fake::default());
        for bytes in [
            &b"dpapi"[..],
            b"tpm-of-the-future\nsealed",
            b"\nsealed",
            b"",
            b"dpapi\nnot sealed by this protector",
        ] {
            std::fs::write(scratch.file(), bytes).unwrap();
            assert!(store.get().is_none());
        }
    }

    #[test]
    fn a_seal_that_does_not_open_again_is_never_written() {
        let scratch = Scratch::new("unopenable");
        let fake = Fake::default();
        fake.seal_badly.set(true);
        let store = scratch.store(fake);
        assert!(!store.put(KEY));
        assert!(!scratch.file().exists());
    }

    #[test]
    fn a_protector_that_will_not_seal_keeps_nothing() {
        let scratch = Scratch::new("refusing");
        let fake = Fake::default();
        fake.refuse_to_seal.set(true);
        let store = scratch.store(fake);
        assert!(!store.put(KEY));
        assert!(!scratch.file().exists());
        assert!(store.get().is_none());
        assert!(store.delete());
    }

    #[test]
    fn a_failed_seal_refuses_the_save_and_leaves_the_last_good_one_alone() {
        let scratch = Scratch::new("required");
        let keeping = SecretKeyStore::new(
            scratch.0.join("secret-key"),
            Some(Box::new(scratch.store(Fake::default()))),
        );
        keeping.save(KEY).unwrap();
        assert_eq!(keeping.load().unwrap().0.trim(), KEY);

        let refusing = Fake::default();
        refusing.refuse_to_seal.set(true);
        let failing = SecretKeyStore::new(
            scratch.0.join("secret-key"),
            Some(Box::new(scratch.store(refusing))),
        );
        assert!(failing.save(OTHER).is_err());
        assert!(!scratch.0.join("secret-key").exists());
        assert!(!scratch.0.join("secret-key.tmp").exists());
        assert_eq!(keeping.load().unwrap().0.trim(), KEY);
    }
}
