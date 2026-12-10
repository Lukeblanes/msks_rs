//! The msksd YAML configuration file (original: `msks.config`).
//!
//! Precedence: env > config file > built-in defaults. A config key is its
//! `MSKSD_*` variable with the prefix stripped and lowercased; hyphen and
//! underscore spell the same key. The file is folded under the live
//! environment, so every value goes through one validation path.

use crate::settings::Env;
use std::path::Path;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/msks/msksd.yaml";

/// Parse the YAML text into a flat `MSKSD_*` layer.
pub fn parse_config(text: &str) -> Result<Env, String> {
    let doc: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| format!("invalid YAML: {e}"))?;
    let mut out = Env::new();
    let map = match doc {
        serde_yaml_ng::Value::Null => return Ok(out),
        serde_yaml_ng::Value::Mapping(m) => m,
        _ => return Err("the config file must be a mapping of keys to values".into()),
    };
    for (k, v) in map {
        let serde_yaml_ng::Value::String(key) = k else {
            return Err("config keys must be strings".into());
        };
        let name = format!("MSKSD_{}", key.replace('-', "_").to_uppercase());
        let value = match v {
            serde_yaml_ng::Value::Null => String::new(),
            serde_yaml_ng::Value::Bool(b) => b.to_string(),
            serde_yaml_ng::Value::Number(n) => n.to_string(),
            serde_yaml_ng::Value::String(s) => s,
            other => serde_json::to_string(&other).map_err(|e| format!("{key}: {e}"))?,
        };
        out.insert(name, value);
    }
    Ok(out)
}

/// How `--config` was given.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigSource {
    /// Bare `msksd`: `$MSKSD_CONFIG_DIR/msksd.yaml` or the default path; a missing file is fine.
    Default,
    /// `--config PATH`: the file must exist.
    Path(String),
    /// `--config=none`: environment and defaults only.
    None,
}

impl ConfigSource {
    pub fn from_arg(arg: Option<&str>) -> Self {
        match arg {
            None => Self::Default,
            Some("none") => Self::None,
            Some(p) => Self::Path(p.to_string()),
        }
    }
}

/// The effective environment: file values underneath the live environment.
pub fn layered_env(source: &ConfigSource, live: &Env) -> Result<Env, String> {
    let file = match source {
        ConfigSource::None => None,
        ConfigSource::Path(p) => Some(
            std::fs::read_to_string(p).map_err(|e| format!("cannot read config file {p}: {e}"))?,
        ),
        ConfigSource::Default => {
            let path = match live.get("MSKSD_CONFIG_DIR").filter(|d| !d.is_empty()) {
                Some(d) => Path::new(d).join("msksd.yaml"),
                None => Path::new(DEFAULT_CONFIG_PATH).to_path_buf(),
            };
            std::fs::read_to_string(&path).ok()
        }
    };
    let mut env = match file {
        Some(t) => parse_config(&t)?,
        None => Env::new(),
    };
    env.extend(live.iter().map(|(k, v)| (k.clone(), v.clone())));
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_env_names() {
        let e = parse_config("port: 9000\naccess-log: true\nstate_dir: /x\nhost: ''\n").unwrap();
        assert_eq!(e["MSKSD_PORT"], "9000");
        assert_eq!(e["MSKSD_ACCESS_LOG"], "true");
        assert_eq!(e["MSKSD_STATE_DIR"], "/x");
        assert_eq!(e["MSKSD_HOST"], "");
    }

    #[test]
    fn env_beats_file() {
        let live: Env = [("MSKSD_PORT".to_string(), "1".to_string())].into();
        let dir = std::env::temp_dir().join(format!("msks-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("c.yaml");
        std::fs::write(&f, "port: 2\nhost: 0.0.0.0\n").unwrap();
        let e = layered_env(&ConfigSource::Path(f.to_string_lossy().into()), &live).unwrap();
        assert_eq!(e["MSKSD_PORT"], "1");
        assert_eq!(e["MSKSD_HOST"], "0.0.0.0");
        assert!(layered_env(&ConfigSource::Path("/nonexistent/x.yaml".into()), &live).is_err());
        assert!(layered_env(&ConfigSource::None, &live).unwrap().len() == 1);
    }

    #[test]
    fn non_mapping_is_refused() {
        assert!(parse_config("- a\n- b\n").is_err());
        assert!(parse_config("").unwrap().is_empty());
    }
}
