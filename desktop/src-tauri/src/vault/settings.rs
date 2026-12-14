use std::path::Path;

use serde::{Deserialize, Serialize};

pub const AUTO_LOCK_CHOICES: [u32; 4] = [1, 5, 15, 60];

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub auto_lock_minutes: u32,
    #[serde(default)]
    pub ssh_agent: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 5,
            ssh_agent: false,
        }
    }
}

fn file(dir: &Path) -> std::path::PathBuf {
    dir.join("settings.json")
}

pub fn load(dir: &Path) -> Settings {
    std::fs::read(file(dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Settings>(&bytes).ok())
        .filter(|settings| AUTO_LOCK_CHOICES.contains(&settings.auto_lock_minutes))
        .unwrap_or_default()
}

pub fn save(dir: &Path, settings: Settings) -> std::io::Result<()> {
    crate::platform::files::private_dir(dir)?;
    let bytes = serde_json::to_vec(&settings).map_err(std::io::Error::other)?;
    crate::platform::files::write_private(&file(dir), &bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn unknown_auto_lock_values_fall_back_to_the_default() {
        let scratch = crate::vault::testing::Scratch::new("settings");
        let dir = &scratch.session.dir;
        assert_eq!(super::load(dir), super::Settings::default());
        super::save(
            dir,
            super::Settings {
                auto_lock_minutes: 15,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(super::load(dir).auto_lock_minutes, 15);
        super::save(
            dir,
            super::Settings {
                auto_lock_minutes: 0,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(super::load(dir), super::Settings::default());
    }
}
