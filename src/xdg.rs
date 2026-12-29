//! Minimal XDG Base Directory resolution for lastref.
//!
//! Only the directory variables lastref needs are resolved:
//! `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME`.
//! Per the XDG Base Directory Specification, unset, empty, or relative values
//! fall back to the corresponding directory under `$HOME`. If that fallback is
//! needed and `$HOME` is unavailable, resolution fails with a clear error
//! instead of guessing a path.

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// Directory name used under each XDG base directory for lastref's own files.
pub const APP_DIR: &str = "lastref";

/// Resolved XDG base directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdgDirs {
    pub config_home: PathBuf,
    pub data_home: PathBuf,
    pub state_home: PathBuf,
    pub cache_home: PathBuf,
}

/// Errors from resolving XDG directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XdgError {
    /// A default under `$HOME` was needed, but `HOME` was unset or empty.
    MissingHome { variable: &'static str },
    /// A default under `$HOME` was needed, but `HOME` was not absolute.
    InvalidHome {
        variable: &'static str,
        value: OsString,
    },
}

impl fmt::Display for XdgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHome { variable } => {
                write!(f, "cannot resolve {variable}: HOME is not set or is empty")
            }
            Self::InvalidHome { variable, value } => write!(
                f,
                "cannot resolve {variable}: HOME is not an absolute path: {}",
                value.to_string_lossy()
            ),
        }
    }
}

impl std::error::Error for XdgError {}

impl XdgDirs {
    /// Resolve directories from the process environment.
    pub fn from_env() -> Result<Self, XdgError> {
        Self::from_lookup(|name| env::var_os(name))
    }

    /// Resolve directories using an injectable environment lookup.
    ///
    /// This keeps tests deterministic without mutating global process state.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, XdgError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        Ok(Self {
            config_home: resolve(&lookup, "XDG_CONFIG_HOME", ".config")?,
            data_home: resolve(&lookup, "XDG_DATA_HOME", ".local/share")?,
            state_home: resolve(&lookup, "XDG_STATE_HOME", ".local/state")?,
            cache_home: resolve(&lookup, "XDG_CACHE_HOME", ".cache")?,
        })
    }

    /// lastref's configuration directory (`$XDG_CONFIG_HOME/lastref`).
    pub fn config_dir(&self) -> PathBuf {
        self.config_home.join(APP_DIR)
    }

    /// lastref's data directory (`$XDG_DATA_HOME/lastref`).
    pub fn data_dir(&self) -> PathBuf {
        self.data_home.join(APP_DIR)
    }

    /// lastref's state directory (`$XDG_STATE_HOME/lastref`).
    pub fn state_dir(&self) -> PathBuf {
        self.state_home.join(APP_DIR)
    }

    /// lastref's cache directory (`$XDG_CACHE_HOME/lastref`).
    pub fn cache_dir(&self) -> PathBuf {
        self.cache_home.join(APP_DIR)
    }
}

fn resolve<F>(lookup: &F, variable: &'static str, home_suffix: &str) -> Result<PathBuf, XdgError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(value) = lookup(variable)
        && !value.is_empty()
    {
        let path = PathBuf::from(&value);
        if path.is_absolute() {
            return Ok(path);
        }
        // Relative values are invalid per the spec; ignore them and fall
        // back to the default under HOME.
    }

    let home = lookup("HOME")
        .filter(|value| !value.is_empty())
        .ok_or(XdgError::MissingHome { variable })?;
    let home_path = PathBuf::from(&home);
    if !home_path.is_absolute() {
        return Err(XdgError::InvalidHome {
            variable,
            value: home,
        });
    }

    Ok(home_path.join(home_suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs_from(pairs: &[(&str, &str)]) -> Result<XdgDirs, XdgError> {
        XdgDirs::from_lookup(|name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        })
    }

    #[test]
    fn defaults_to_home_when_xdg_variables_are_unset() {
        let dirs = dirs_from(&[("HOME", "/home/alice")]).expect("resolve");

        assert_eq!(dirs.config_home, PathBuf::from("/home/alice/.config"));
        assert_eq!(dirs.data_home, PathBuf::from("/home/alice/.local/share"));
        assert_eq!(dirs.state_home, PathBuf::from("/home/alice/.local/state"));
        assert_eq!(dirs.cache_home, PathBuf::from("/home/alice/.cache"));
    }

    #[test]
    fn respects_absolute_xdg_variables() {
        let dirs = dirs_from(&[
            ("HOME", "/home/alice"),
            ("XDG_CONFIG_HOME", "/cfg"),
            ("XDG_DATA_HOME", "/data"),
            ("XDG_STATE_HOME", "/state"),
            ("XDG_CACHE_HOME", "/cache"),
        ])
        .expect("resolve");

        assert_eq!(dirs.config_home, PathBuf::from("/cfg"));
        assert_eq!(dirs.data_home, PathBuf::from("/data"));
        assert_eq!(dirs.state_home, PathBuf::from("/state"));
        assert_eq!(dirs.cache_home, PathBuf::from("/cache"));
    }

    #[test]
    fn empty_xdg_variables_fall_back_to_home() {
        let dirs = dirs_from(&[
            ("HOME", "/home/alice"),
            ("XDG_CONFIG_HOME", ""),
            ("XDG_DATA_HOME", ""),
            ("XDG_STATE_HOME", ""),
            ("XDG_CACHE_HOME", ""),
        ])
        .expect("resolve");

        assert_eq!(dirs.config_home, PathBuf::from("/home/alice/.config"));
        assert_eq!(dirs.data_home, PathBuf::from("/home/alice/.local/share"));
        assert_eq!(dirs.state_home, PathBuf::from("/home/alice/.local/state"));
        assert_eq!(dirs.cache_home, PathBuf::from("/home/alice/.cache"));
    }

    #[test]
    fn relative_xdg_variables_are_ignored() {
        let dirs = dirs_from(&[
            ("HOME", "/home/alice"),
            ("XDG_CONFIG_HOME", "relative/config"),
            ("XDG_DATA_HOME", "./data"),
            ("XDG_STATE_HOME", "../state"),
            ("XDG_CACHE_HOME", "cache"),
        ])
        .expect("resolve");

        assert_eq!(dirs.config_home, PathBuf::from("/home/alice/.config"));
        assert_eq!(dirs.data_home, PathBuf::from("/home/alice/.local/share"));
        assert_eq!(dirs.state_home, PathBuf::from("/home/alice/.local/state"));
        assert_eq!(dirs.cache_home, PathBuf::from("/home/alice/.cache"));
    }

    #[test]
    fn absolute_xdg_variables_work_without_home() {
        let dirs = dirs_from(&[
            ("XDG_CONFIG_HOME", "/cfg"),
            ("XDG_DATA_HOME", "/data"),
            ("XDG_STATE_HOME", "/state"),
            ("XDG_CACHE_HOME", "/cache"),
        ])
        .expect("resolve");

        assert_eq!(dirs.config_dir(), PathBuf::from("/cfg/lastref"));
        assert_eq!(dirs.data_dir(), PathBuf::from("/data/lastref"));
        assert_eq!(dirs.state_dir(), PathBuf::from("/state/lastref"));
        assert_eq!(dirs.cache_dir(), PathBuf::from("/cache/lastref"));
    }

    #[test]
    fn missing_home_is_an_error_when_default_is_needed() {
        let result = dirs_from(&[]);
        assert_eq!(
            result,
            Err(XdgError::MissingHome {
                variable: "XDG_CONFIG_HOME"
            })
        );
    }

    #[test]
    fn empty_home_is_treated_as_missing() {
        let result = dirs_from(&[("HOME", "")]);
        assert_eq!(
            result,
            Err(XdgError::MissingHome {
                variable: "XDG_CONFIG_HOME"
            })
        );
    }

    #[test]
    fn relative_home_is_rejected() {
        let result = dirs_from(&[("HOME", "home/alice")]);
        assert_eq!(
            result,
            Err(XdgError::InvalidHome {
                variable: "XDG_CONFIG_HOME",
                value: OsString::from("home/alice"),
            })
        );
    }

    #[test]
    fn per_app_directories_live_under_lastref() {
        let dirs = dirs_from(&[("HOME", "/home/alice")]).expect("resolve");

        assert_eq!(
            dirs.config_dir(),
            PathBuf::from("/home/alice/.config/lastref")
        );
        assert_eq!(
            dirs.data_dir(),
            PathBuf::from("/home/alice/.local/share/lastref")
        );
        assert_eq!(
            dirs.state_dir(),
            PathBuf::from("/home/alice/.local/state/lastref")
        );
        assert_eq!(
            dirs.cache_dir(),
            PathBuf::from("/home/alice/.cache/lastref")
        );
    }

    #[test]
    fn preserves_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt;

        let config = OsString::from_vec(b"/tmp/cfg-\xff".to_vec());
        let dirs = XdgDirs::from_lookup(|name| match name {
            "XDG_CONFIG_HOME" => Some(config.clone()),
            "XDG_DATA_HOME" => Some(OsString::from("/data")),
            "XDG_STATE_HOME" => Some(OsString::from("/state")),
            "XDG_CACHE_HOME" => Some(OsString::from("/cache")),
            _ => None,
        })
        .expect("resolve");

        assert_eq!(dirs.config_home.as_os_str(), config.as_os_str());
    }

    #[test]
    fn error_messages_name_the_variable() {
        let err = dirs_from(&[]).expect_err("missing HOME");
        let message = err.to_string();
        assert!(message.contains("XDG_CONFIG_HOME"), "{message}");
        assert!(message.contains("HOME"), "{message}");
    }
}
