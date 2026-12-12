mod dpapi;
mod hello;

use std::path::Path;

use ::windows::Storage::Streams::{DataReader, IBuffer};

use crate::protected::Protector;

pub(crate) fn protectors(dir: &Path) -> Vec<Box<dyn Protector>> {
    let mut protectors: Vec<Box<dyn Protector>> = Vec::new();
    if let Some(hello) = hello::Hello::new(dir) {
        protectors.push(Box::new(hello));
    }
    protectors.push(Box::new(dpapi::Dpapi));
    protectors
}

fn on_thread<T: Send>(work: impl FnOnce() -> T + Send) -> Option<T> {
    std::thread::scope(|scope| scope.spawn(work).join().ok())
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

    use super::dpapi::Dpapi;
    use super::hello::Hello;
    use crate::protected::{Protected, Protector};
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

        fn store(&self, protectors: Vec<Box<dyn Protector>>) -> SecretKeyStore {
            SecretKeyStore::new(
                self.0.join("secret-key"),
                Some(Box::new(Protected::new(
                    self.0.join("secret-key-protected"),
                    protectors,
                ))),
            )
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn windows_data_protection_keeps_the_secret_key_for_this_user_account() {
        let scratch = Scratch::new("dpapi");
        let store = scratch.store(vec![Box::new(Dpapi)]);
        store.save(KEY).unwrap();
        assert!(!store.file().exists());
        assert_eq!(store.location(), Location::Dpapi);
        let (text, location) = store.load().unwrap();
        assert_eq!(text.trim(), KEY);
        assert_eq!(location, Location::Dpapi);
        store.forget().unwrap();
        assert!(store.load().is_none());
    }

    #[test]
    fn a_sealed_secret_key_is_opaque_and_a_damaged_one_opens_nothing() {
        let sealed = Dpapi.seal(KEY.as_bytes()).unwrap();
        assert!(
            !sealed
                .windows(KEY.len())
                .any(|window| window == KEY.as_bytes())
        );
        assert_eq!(Dpapi.open(&sealed).unwrap().as_slice(), KEY.as_bytes());
        assert!(Dpapi.open(&sealed[..sealed.len() - 1]).is_none());
    }

    #[test]
    fn windows_hello_is_offered_first_only_when_this_device_has_it() {
        let scratch = Scratch::new("offered");
        let protectors = super::protectors(&scratch.0);
        assert_eq!(
            protectors.first().map(|protector| protector.location())
                == Some(Location::WindowsHello),
            Hello::new(&scratch.0).is_some()
        );
        assert_eq!(
            protectors.last().map(|protector| protector.location()),
            Some(Location::Dpapi)
        );
    }

    #[test]
    #[ignore = "asks for a Windows Hello gesture, so it needs an interactive user"]
    fn windows_hello_keeps_the_secret_key_behind_a_gesture() {
        let scratch = Scratch::new("hello");
        let hello = Hello::new(&scratch.0).expect("this device has no Windows Hello");
        let sealed = hello.seal(KEY.as_bytes()).unwrap();
        assert_eq!(hello.open(&sealed).unwrap().as_slice(), KEY.as_bytes());
        let store = scratch.store(vec![Box::new(Hello::new(&scratch.0).unwrap())]);
        store.save(KEY).unwrap();
        assert_eq!(store.location(), Location::WindowsHello);
        assert_eq!(store.load().unwrap().0.trim(), KEY);
    }
}
