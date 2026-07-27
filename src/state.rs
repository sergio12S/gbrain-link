use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use directories::ProjectDirs;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone)]
pub struct StatePaths {
    pub root: PathBuf,
}

impl StatePaths {
    pub fn new(override_dir: Option<PathBuf>) -> Result<Self> {
        let root = match override_dir {
            Some(path) => path,
            None => ProjectDirs::from("dev", "gbrain", "gbrain-link")
                .context("could not determine the user config directory")?
                .config_dir()
                .to_path_buf(),
        };
        fs::create_dir_all(&root)
            .with_context(|| format!("failed to create {}", root.display()))?;
        Ok(Self { root })
    }

    pub fn identity_path(&self) -> PathBuf {
        self.root.join("identity.json")
    }

    pub fn trusted_clients_path(&self) -> PathBuf {
        self.root.join("trusted-clients.json")
    }

    pub fn trusted_servers_path(&self) -> PathBuf {
        self.root.join("trusted-servers.json")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    private_key_b64: String,
    public_key_b64: String,
}

impl Identity {
    pub fn load_or_create(paths: &StatePaths) -> Result<Self> {
        let path = paths.identity_path();
        if path.exists() {
            let identity: Self = serde_json::from_slice(&fs::read(&path)?)?;
            if identity.private_key()?.len() != 32 || identity.public_key()?.len() != 32 {
                bail!("identity at {} has invalid key length", path.display());
            }
            return Ok(identity);
        }

        let mut private_bytes = [0_u8; 32];
        OsRng.fill_bytes(&mut private_bytes);
        let private = StaticSecret::from(private_bytes);
        let public = PublicKey::from(&private);
        let identity = Self {
            private_key_b64: BASE64.encode(private.to_bytes()),
            public_key_b64: BASE64.encode(public.as_bytes()),
        };
        write_private_json(&path, &identity)?;
        Ok(identity)
    }

    pub fn private_key(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(&self.private_key_b64)
            .context("invalid private identity key")
    }

    pub fn public_key(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(&self.public_key_b64)
            .context("invalid public identity key")
    }

    pub fn fingerprint(&self) -> Result<String> {
        Ok(fingerprint(&self.public_key()?))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub name: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub paired_at: String,
}

impl TrustedDevice {
    pub fn new(name: String, public_key: &[u8]) -> Self {
        Self {
            name,
            public_key_b64: BASE64.encode(public_key),
            fingerprint: fingerprint(public_key),
            paired_at: Utc::now().to_rfc3339(),
        }
    }

    pub fn matches(&self, public_key: &[u8]) -> bool {
        BASE64
            .decode(&self.public_key_b64)
            .map(|stored| constant_time_eq(&stored, public_key))
            .unwrap_or(false)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrustStore {
    pub devices: Vec<TrustedDevice>,
}

impl TrustStore {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        serde_json::from_slice(&fs::read(path)?)
            .with_context(|| format!("failed to parse {}", path.display()))
    }

    pub fn contains(&self, public_key: &[u8]) -> bool {
        self.devices.iter().any(|device| device.matches(public_key))
    }

    pub fn add(&mut self, name: String, public_key: &[u8]) {
        self.devices.retain(|device| !device.matches(public_key));
        self.devices.push(TrustedDevice::new(name, public_key));
    }

    pub fn revoke(&mut self, fingerprint_prefix: &str) -> usize {
        let before = self.devices.len();
        self.devices
            .retain(|device| !device.fingerprint.starts_with(fingerprint_prefix));
        before - self.devices.len()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private_json(path, self)
    }
}

pub fn fingerprint(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    hex_lower(&digest[..8])
}

pub fn short_auth_string(handshake_hash: &[u8]) -> String {
    let digest = Sha256::digest(handshake_hash);
    let value = u32::from_be_bytes(digest[..4].try_into().unwrap()) % 1_000_000;
    format!("{value:06}")
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn write_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    set_private_permissions(&tmp)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_trust_store_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let paths = StatePaths::new(Some(temp.path().to_path_buf())).unwrap();
        let first = Identity::load_or_create(&paths).unwrap();
        let second = Identity::load_or_create(&paths).unwrap();
        assert_eq!(first.public_key().unwrap(), second.public_key().unwrap());

        let mut store = TrustStore::default();
        store.add("ubuntu".into(), &first.public_key().unwrap());
        store.save(&paths.trusted_clients_path()).unwrap();
        let loaded = TrustStore::load(&paths.trusted_clients_path()).unwrap();
        assert!(loaded.contains(&first.public_key().unwrap()));
    }

    #[test]
    fn sas_is_six_digits_and_deterministic() {
        let one = short_auth_string(b"handshake transcript");
        let two = short_auth_string(b"handshake transcript");
        assert_eq!(one, two);
        assert_eq!(one.len(), 6);
        assert!(one.chars().all(|character| character.is_ascii_digit()));
    }
}
