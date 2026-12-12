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
    protectors: Vec<Box<dyn Protector>>,
}

impl Protected {
    pub fn new(file: PathBuf, protectors: Vec<Box<dyn Protector>>) -> Self {
        Self { file, protectors }
    }

    fn stored(&self) -> Option<(Location, Vec<u8>)> {
        let bytes = std::fs::read(&self.file).ok()?;
        let split = bytes.iter().position(|byte| *byte == b'\n')?;
        let location = Location::from_id(std::str::from_utf8(&bytes[..split]).ok()?)?;
        Some((location, bytes[split + 1..].to_vec()))
    }

    fn protector(&self, location: Location) -> Option<&dyn Protector> {
        self.protectors
            .iter()
            .map(Box::as_ref)
            .find(|protector| protector.location() == location)
    }

    fn preferred(&self) -> Option<&dyn Protector> {
        self.protectors.first().map(Box::as_ref)
    }
}

impl Keystore for Protected {
    fn location(&self) -> Location {
        self.stored()
            .map(|(location, _)| location)
            .or_else(|| self.preferred().map(Protector::location))
            .unwrap_or(Location::File)
    }

    fn put(&self, secret: &str) -> bool {
        self.protectors.iter().any(|protector| {
            protector.seal(secret.as_bytes()).is_some_and(|sealed| {
                write_private(
                    &self.file,
                    &[protector.location().id().as_bytes(), b"\n", &sealed],
                )
                .is_ok()
            })
        })
    }

    fn get(&self) -> Option<Zeroizing<String>> {
        let (location, sealed) = self.stored()?;
        let plaintext = self.protector(location)?.open(&sealed)?;
        Some(Zeroizing::new(
            std::str::from_utf8(&plaintext).ok()?.to_owned(),
        ))
    }

    fn delete(&self) -> bool {
        remove(&self.file).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const KEY: &str = "S1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH";

    struct Fake {
        location: Location,
        refuse: Cell<bool>,
    }

    impl Fake {
        fn at(location: Location) -> Self {
            Self {
                location,
                refuse: Cell::new(false),
            }
        }
    }

    impl Protector for Fake {
        fn location(&self) -> Location {
            self.location
        }

        fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
            (!self.refuse.get()).then(|| {
                let mut sealed = self.location.id().as_bytes().to_vec();
                sealed.extend(plaintext.iter().map(|byte| !byte));
                sealed
            })
        }

        fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
            let plaintext = sealed.strip_prefix(self.location.id().as_bytes())?;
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

        fn store(&self, protectors: Vec<Box<dyn Protector>>) -> Protected {
            Protected::new(self.0.join("secret-key-protected"), protectors)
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
        let store = scratch.store(vec![Box::new(Fake::at(Location::Dpapi))]);
        assert_eq!(store.location(), Location::Dpapi);
        assert!(store.put(KEY));
        let bytes = std::fs::read(scratch.file()).unwrap();
        assert!(bytes.starts_with(b"dpapi\n"));
        assert!(!bytes.ends_with(KEY.as_bytes()));
        assert_eq!(store.get().unwrap().as_str(), KEY);
        assert_eq!(store.location(), Location::Dpapi);
        assert!(store.delete());
        assert!(store.get().is_none());
        assert!(!scratch.file().exists());
    }

    #[test]
    fn the_first_protector_seals_and_the_rest_only_open() {
        let scratch = Scratch::new("order");
        let weaker = scratch.store(vec![Box::new(Fake::at(Location::Dpapi))]);
        assert!(weaker.put(KEY));
        let stronger = scratch.store(vec![
            Box::new(Fake::at(Location::WindowsHello)),
            Box::new(Fake::at(Location::Dpapi)),
        ]);
        assert_eq!(stronger.location(), Location::Dpapi);
        assert_eq!(stronger.get().unwrap().as_str(), KEY);
        assert!(stronger.put(KEY));
        assert_eq!(stronger.location(), Location::WindowsHello);
        assert!(
            std::fs::read(scratch.file())
                .unwrap()
                .starts_with(b"windows-hello\n")
        );
        assert_eq!(stronger.get().unwrap().as_str(), KEY);
        assert!(weaker.get().is_none());
    }

    #[test]
    fn a_protection_this_device_no_longer_has_opens_nothing_and_is_still_named() {
        let scratch = Scratch::new("gone");
        scratch
            .store(vec![Box::new(Fake::at(Location::WindowsHello))])
            .put(KEY);
        let store = scratch.store(vec![Box::new(Fake::at(Location::Dpapi))]);
        assert_eq!(store.location(), Location::WindowsHello);
        assert!(store.get().is_none());
        assert!(store.put(KEY));
        assert_eq!(store.location(), Location::Dpapi);
    }

    #[test]
    fn a_file_without_a_name_or_with_an_unknown_one_opens_nothing() {
        let scratch = Scratch::new("damaged");
        let store = scratch.store(vec![Box::new(Fake::at(Location::Dpapi))]);
        for bytes in [
            &b"dpapi"[..],
            b"tpm-of-the-future\nsealed",
            b"\nsealed",
            b"",
        ] {
            std::fs::write(scratch.file(), bytes).unwrap();
            assert!(store.get().is_none());
        }
        std::fs::write(scratch.file(), b"dpapi\nnot sealed by this protector").unwrap();
        assert!(store.get().is_none());
        assert_eq!(store.location(), Location::Dpapi);
    }

    #[test]
    fn a_protector_that_will_not_seal_hands_over_to_the_next() {
        let scratch = Scratch::new("refusing");
        let refusing = Fake::at(Location::WindowsHello);
        refusing.refuse.set(true);
        let store = scratch.store(vec![
            Box::new(refusing),
            Box::new(Fake::at(Location::Dpapi)),
        ]);
        assert!(store.put(KEY));
        assert_eq!(store.location(), Location::Dpapi);
        assert_eq!(store.get().unwrap().as_str(), KEY);
    }

    #[test]
    fn with_every_protector_refusing_nothing_is_kept() {
        let scratch = Scratch::new("all-refusing");
        let fake = Fake::at(Location::Dpapi);
        fake.refuse.set(true);
        let store = scratch.store(vec![Box::new(fake)]);
        assert!(!store.put(KEY));
        assert!(!scratch.file().exists());
        assert!(store.get().is_none());
        assert!(store.delete());
    }

    #[test]
    fn with_no_protector_at_all_nothing_is_kept_and_the_file_wins() {
        let scratch = Scratch::new("none");
        let store = scratch.store(Vec::new());
        assert_eq!(store.location(), Location::File);
        assert!(!store.put(KEY));
        assert!(store.get().is_none());
    }
}
