//! The window's settings, per user: `%LOCALAPPDATA%\RuShido\settings.json`. A missing or damaged file means the defaults.

use std::path::{Path, PathBuf};

use apfs_core::lang::Lang;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// The display language of Windows; English when RuShido does not speak it.
    #[default]
    System,
    Vi,
    En,
    Zh,
}

impl Language {
    pub fn lang(self) -> Lang {
        match self {
            Language::System => apfs_windows::display_language().unwrap_or(Lang::En),
            Language::Vi => Lang::Vi,
            Language::En => Lang::En,
            Language::Zh => Lang::Zh,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    pub language: Language,
    /// Open a drive in Explorer when it is mounted while the window is open.
    pub auto_open: bool,
    /// List the macOS system volumes (never mounted).
    pub show_system: bool,
    /// Ask GitHub for a newer release while the window is open.
    pub check_updates: bool,
    /// The release the user does not want to hear about again.
    pub skipped_update: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self { theme: Theme::System, language: Language::System, auto_open: false, show_system: false, check_updates: true, skipped_update: String::new() }
    }
}

fn path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("RuShido").join("settings.json"))
}

impl Settings {
    pub fn load() -> Self {
        path().map(|p| Self::load_from(&p)).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(&path().ok_or("LOCALAPPDATA")?)
    }

    fn load_from(p: &Path) -> Self {
        std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save_to(&self, p: &Path) -> Result<(), String> {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(p, json).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_damaged_file() {
        let dir = std::env::temp_dir().join(format!("rushido-settings-test-{}", std::process::id()));
        let p = dir.join("settings.json");
        assert_eq!(Settings::load_from(&p), Settings::default());
        let s = Settings { theme: Theme::Dark, language: Language::Zh, auto_open: true, show_system: true, check_updates: false, skipped_update: "1.9.1 (build 4)".into() };
        s.save_to(&p).unwrap();
        assert_eq!(Settings::load_from(&p), s);
        std::fs::write(&p, b"{\"theme\":\"light\"}").unwrap();
        assert_eq!(Settings::load_from(&p), Settings { theme: Theme::Light, ..Default::default() });
        std::fs::write(&p, b"{oops").unwrap();
        assert_eq!(Settings::load_from(&p), Settings::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
