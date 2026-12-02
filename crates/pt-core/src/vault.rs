//! Master-password vault: keep the credential file portable without keeping
//! it readable.
//!
//! The OS credential store (see `pt-gui::creds`) protects a secret only on the
//! machine that holds the logged-in user profile. Copy `sessions.json` and its
//! credentials to another machine and nothing can be decrypted. A vault takes
//! the opposite trade: the key comes from a password the user remembers, and
//! all KDF parameters plus salts travel with the data. Wrong machine, same
//! master password — everything opens. Forget the password and there is no
//! recovery; that is the design, not a bug.
//!
//! ## Two key layers
//!
//! ```text
//! master password --Argon2id(salt, params)--> KEK --AES-256-GCM--> wrapped DEK
//!                                                                    |
//!                                          DEK --AES-256-GCM--> each credential
//! ```
//!
//! Records are encrypted with a random DEK and the master password only wraps
//! that one key, so changing the master password is O(1): re-wrap the DEK,
//! never rewrite every record. There is no "half migrated" state to repair.
//!
//! ## Storage shape
//!
//! Both files live next to `sessions.json`:
//!
//! - `vault.json` — id, KDF spec (verbatim JSON), wrapped DEK, verify sentinel.
//! - `vault-data.json` — `{ "password:alice@host": "v2:<base64>", ... }`.
//!
//! Values carry their own `v2:` prefix, so a file copied mid-migration can
//! still hold plaintext alongside ciphertext. Unlike the migration window,
//! once the vault is unlocked a decryption failure is a real failure: never
//! fall back to returning the base64 as if it were the password.
//!
//! This module never touches the credential store. Remembering the DEK on the
//! local machine (and handing it back at startup) belongs to the GUI layer.

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng as AeadRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};
use zeroize::Zeroizing;

const V2: &str = "v2:";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;

const AAD_FIELD: &[u8] = b"pt/v2/";
const AAD_DEK: &[u8] = b"pt/dek/v1";
const AAD_VERIFY: &[u8] = b"pt/verify/v1";
const VERIFY_PLAIN: &[u8] = b"putty-rs/vault/verify/v1";

/// RFC 9106 §4, second recommended tier. The commonly quoted OWASP numbers
/// (19 MiB / t=2) target server-side login throughput; here Argon2 runs once
/// per app start, so a desktop can afford a much higher work factor.
const DEFAULT_M_COST: u32 = 65536; // KiB = 64 MiB
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 4;

const DAMAGED: &str = "<damaged>";

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

// ——— field kinds ———

/// Bound into the AEAD's AAD. Using the field *kind* rather than the account
/// name means a passphrase ciphertext cannot be pasted into the TOTP slot,
/// while copying a whole session profile keeps all of its secrets readable.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Field {
    Password,
    Passphrase,
    Totp,
    ApiKey,
}

impl Field {
    pub fn tag(self) -> &'static str {
        match self {
            Field::Password => "password",
            Field::Passphrase => "passphrase",
            Field::Totp => "totp",
            Field::ApiKey => "apikey",
        }
    }

    fn aad(self) -> Vec<u8> {
        let mut v = Vec::with_capacity(AAD_FIELD.len() + 10);
        v.extend_from_slice(AAD_FIELD);
        v.extend_from_slice(self.tag().as_bytes());
        v
    }

    fn account_key(self, account: &str) -> String {
        format!("{}:{}", self.tag(), account)
    }
}

// ——— KDF parameters ———

/// Stored *verbatim* alongside the wrapped key. Never hard-code defaults when
/// reading: a future change to them would permanently lock old vaults.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KdfSpec {
    pub alg: String,
    pub ver: u32,
    /// KiB.
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub len: u32,
    pub salt: String,
}

impl KdfSpec {
    pub fn generate() -> Self {
        Self::generate_with(DEFAULT_M_COST, DEFAULT_T_COST, DEFAULT_P_COST)
    }

    /// Cheap parameters for tests; production always uses [`Self::generate`].
    pub fn generate_with(m: u32, t: u32, p: u32) -> Self {
        let mut salt = [0u8; SALT_LEN];
        AeadRng.fill_bytes(&mut salt);
        Self {
            alg: "argon2id".into(),
            ver: 0x13,
            m,
            t,
            p,
            len: KEY_LEN as u32,
            salt: b64().encode(salt),
        }
    }

    pub fn damaged() -> Self {
        Self {
            alg: DAMAGED.into(),
            ver: 0,
            m: 0,
            t: 0,
            p: 0,
            len: 0,
            salt: String::new(),
        }
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("cannot serialise vault KDF parameters: {e}"))
    }

    pub fn from_json(s: &str) -> Result<Self, String> {
        serde_json::from_str(s).map_err(|e| format!("vault KDF parameters are corrupted: {e}"))
    }

    fn derive(&self, password: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
        if self.alg == DAMAGED {
            return Err("vault metadata is damaged and cannot be unlocked".into());
        }
        if self.alg != "argon2id" {
            return Err(format!("unsupported vault KDF algorithm: {}", self.alg));
        }
        if self.ver != 0x13 {
            return Err(format!("unsupported Argon2 version: 0x{:x}", self.ver));
        }
        if self.len as usize != KEY_LEN {
            return Err(format!("wrong vault key length: {}", self.len));
        }
        let salt = b64()
            .decode(self.salt.trim())
            .map_err(|_| "vault salt is not valid base64".to_string())?;
        if salt.len() < 8 {
            return Err("vault salt is too short".into());
        }
        let params = Params::new(self.m, self.t, self.p, Some(KEY_LEN))
            .map_err(|e| format!("invalid vault Argon2 parameters: {e}"))?;
        let alg = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        alg.hash_password_into(password.as_bytes(), &salt, out.as_mut())
            .map_err(|e| format!("vault key derivation failed: {e}"))?;
        Ok(out)
    }
}

// ——— primitives ———

/// `base64(nonce || AES-256-GCM(key, plain, aad))`, without a prefix.
fn seal_raw(key: &[u8; KEY_LEN], aad: &[u8], plain: &[u8]) -> Result<String, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce = Aes256Gcm::generate_nonce(&mut AeadRng);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: plain, aad })
        .map_err(|_| "vault encryption failed".to_string())?;
    let mut blob = Vec::with_capacity(NONCE_LEN + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(b64().encode(blob))
}

fn open_raw(key: &[u8; KEY_LEN], aad: &[u8], body: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = b64()
        .decode(body.trim())
        .map_err(|_| "vault ciphertext is not valid base64".to_string())?;
    if raw.len() <= NONCE_LEN {
        return Err("vault ciphertext is too short; it is corrupted".into());
    }
    let (nonce, ct) = raw.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| "vault decryption failed: wrong key, or the data is corrupted".to_string())?;
    Ok(Zeroizing::new(plain))
}

fn dek_aad(kdf_json: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(AAD_DEK.len() + kdf_json.len());
    v.extend_from_slice(AAD_DEK);
    v.extend_from_slice(kdf_json.as_bytes());
    v
}

fn new_dek() -> Zeroizing<[u8; KEY_LEN]> {
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    AeadRng.fill_bytes(dek.as_mut());
    dek
}

pub fn wrap_dek(
    password: &str,
    kdf: &KdfSpec,
    kdf_json: &str,
    dek: &[u8; KEY_LEN],
) -> Result<String, String> {
    let kek = kdf.derive(password)?;
    seal_raw(&kek, &dek_aad(kdf_json), dek.as_slice())
}

pub fn unwrap_dek(
    password: &str,
    kdf: &KdfSpec,
    kdf_json: &str,
    wrapped: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let kek = kdf.derive(password)?;
    let raw = open_raw(&kek, &dek_aad(kdf_json), wrapped)
        .map_err(|_| "wrong master password".to_string())?;
    let dek: [u8; KEY_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "vault data key has the wrong length".to_string())?;
    Ok(Zeroizing::new(dek))
}

fn make_verify(dek: &[u8; KEY_LEN]) -> Result<String, String> {
    seal_raw(dek, AAD_VERIFY, VERIFY_PLAIN)
}

fn check_verify(dek: &[u8; KEY_LEN], stored: &str) -> bool {
    matches!(open_raw(dek, AAD_VERIFY, stored), Ok(p) if p.as_slice() == VERIFY_PLAIN)
}

// ——— on-disk format ———

#[derive(Serialize, Deserialize)]
struct VaultFile {
    id: String,
    kdf: KdfSpec,
    kdf_json: String,
    wrapped_dek: String,
    verify: String,
}

#[derive(Serialize, Deserialize, Default)]
struct CredFile {
    entries: BTreeMap<String, String>,
}

fn meta_path() -> Result<PathBuf, String> {
    let p = crate::config::Config::path().map_err(|e| e.to_string())?;
    Ok(p.with_file_name("vault.json"))
}

fn data_path() -> Result<PathBuf, String> {
    let p = crate::config::Config::path().map_err(|e| e.to_string())?;
    Ok(p.with_file_name("vault-data.json"))
}

fn read_file<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<Option<T>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| format!("{} is corrupted: {e}", path.display()))
}

/// Write via a temp file + rename: a crash during `fs::write` must not leave
/// half a credential file behind.
fn write_file<T: Serialize>(path: &PathBuf, value: &T) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("cannot serialise vault data: {e}"))?;
    fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(())
}

fn load_meta() -> Result<Option<VaultFile>, String> {
    read_file(&meta_path()?)
}

// ——— state ———

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultStatus {
    pub enabled: bool,
    pub unlocked: bool,
}

#[derive(Clone)]
struct Meta {
    id: String,
    kdf: KdfSpec,
    /// Exact JSON text from disk: AAD binds this byte-for-byte.
    kdf_json: String,
    wrapped_dek: String,
    verify: String,
}

enum State {
    Disabled,
    Locked(Meta),
    Unlocked { meta: Meta, dek: Zeroizing<[u8; KEY_LEN]> },
}

struct Vault {
    state: RwLock<State>,
}

impl Default for Vault {
    fn default() -> Self {
        Self { state: RwLock::new(State::Disabled) }
    }
}

static GLOBAL: OnceLock<RwLock<Vault>> = OnceLock::new();

fn global() -> &'static RwLock<Vault> {
    GLOBAL.get_or_init(|| RwLock::new(Vault::default()))
}

fn status_of(state: &State) -> VaultStatus {
    match state {
        State::Disabled => VaultStatus { enabled: false, unlocked: false },
        State::Locked(_) => VaultStatus { enabled: true, unlocked: false },
        State::Unlocked { .. } => VaultStatus { enabled: true, unlocked: true },
    }
}

/// Keep the nested guard's lifetime inside one call: `global()` returns a
/// temporary guard, and returning a borrow from it would be a dangling ref.
fn with_state<T>(f: impl FnOnce(&State) -> T) -> T {
    let g = global().read().unwrap();
    let out = f(&g.state.read().unwrap());
    out
}

/// The outer lock only pins the `Vault` in place; the inner `RwLock` is what
/// guards the state, so a read guard is enough even for mutation.
fn with_state_mut<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let g = global().read().unwrap();
    let out = f(&mut g.state.write().unwrap());
    out
}

/// Called once at GUI startup. With `remembered_dek` (fetched from the OS
/// credential store by the caller) an unlocked vault is restored without
/// asking for the master password — but only after the verify sentinel
/// proves that DEK really belongs to this file.
pub fn init(remembered_dek: Option<[u8; KEY_LEN]>) -> Result<VaultStatus, String> {
    let Some(file) = load_meta()? else {
        with_state_mut(|s| *s = State::Disabled);
        return Ok(status());
    };
    let meta = Meta {
        id: file.id,
        kdf: file.kdf,
        kdf_json: file.kdf_json,
        wrapped_dek: file.wrapped_dek,
        verify: file.verify,
    };
    let state = match remembered_dek {
        Some(dek) if check_verify(&dek, &meta.verify) => {
            State::Unlocked { meta, dek: Zeroizing::new(dek) }
        }
        _ => State::Locked(meta),
    };
    with_state_mut(|s| *s = state);
    Ok(status())
}

pub fn status() -> VaultStatus {
    with_state(status_of)
}

pub fn is_enabled() -> bool {
    status().enabled
}

pub fn vault_id() -> Option<String> {
    with_state(|s| match s {
        State::Disabled => None,
        State::Locked(m) | State::Unlocked { meta: m, .. } => Some(m.id.clone()),
    })
}

/// Copy of the DEK for the caller to hand to the OS credential store.
/// Returns `None` when the vault is disabled or locked.
pub fn dek() -> Option<[u8; KEY_LEN]> {
    with_state(|s| match s {
        State::Unlocked { dek, .. } => Some(**dek),
        _ => None,
    })
}

/// Create the vault. Existing files are never overwritten: an accidental
/// second "Enable" must not orphan every already-encrypted credential.
pub fn enable(master: &str) -> Result<String, String> {
    let path = meta_path()?;
    if path.exists() {
        return Err("a vault already exists; unlock it instead".into());
    }
    if master.is_empty() {
        return Err("master password cannot be empty".into());
    }
    let kdf = KdfSpec::generate();
    let kdf_json = kdf.to_json()?;
    let dek = new_dek();
    let file = VaultFile {
        id: uuid_like(),
        wrapped_dek: wrap_dek(master, &kdf, &kdf_json, &dek)?,
        verify: make_verify(&dek)?,
        kdf,
        kdf_json,
    };
    write_file(&path, &file)?;
    write_file(&data_path()?, &CredFile::default())?;
    let id = file.id.clone();
    with_state_mut(|s| {
        *s = State::Unlocked {
            meta: Meta {
                id: file.id,
                kdf: file.kdf,
                kdf_json: file.kdf_json,
                wrapped_dek: file.wrapped_dek,
                verify: file.verify,
            },
            dek,
        }
    });
    Ok(id)
}

/// A uuid-shaped id without pulling in a uuid crate; used as the credential
/// store account name so multiple vault files never collide.
fn uuid_like() -> String {
    let mut raw = [0u8; 16];
    AeadRng.fill_bytes(&mut raw);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

pub fn unlock(master: &str) -> Result<(), String> {
    let meta = with_state(|s| match s {
        State::Locked(m) => Some(m.clone()),
        _ => None,
    });
    let Some(meta) = meta else { return Ok(()) };
    let dek = unwrap_dek(master, &meta.kdf, &meta.kdf_json, &meta.wrapped_dek)?;
    if !check_verify(&dek, &meta.verify) {
        return Err("wrong master password".into());
    }
    with_state_mut(|s| *s = State::Unlocked { meta, dek });
    Ok(())
}

/// Unlock with a DEK recovered from the OS credential store.
pub fn unlock_with_dek(dek: [u8; KEY_LEN]) -> Result<(), String> {
    let meta = with_state(|s| match s {
        State::Locked(m) => Some(m.clone()),
        _ => None,
    });
    let Some(meta) = meta else { return Ok(()) };
    if !check_verify(&dek, &meta.verify) {
        return Err("the remembered vault key does not match this vault".into());
    }
    with_state_mut(|s| *s = State::Unlocked { meta, dek: Zeroizing::new(dek) });
    Ok(())
}

pub fn lock() {
    with_state_mut(|s| {
        if let State::Unlocked { meta, .. } = s {
            let meta = meta.clone();
            *s = State::Locked(meta);
        }
    });
}

/// Re-wrap the same DEK under a new master password. No record is rewritten,
/// so no record can be left behind with the old key.
pub fn change_master(old: &str, new: &str) -> Result<(), String> {
    if new.is_empty() {
        return Err("master password cannot be empty".into());
    }
    let (meta, dek) = with_state(|s| match s {
        State::Unlocked { meta, dek } => Some((meta.clone(), **dek)),
        _ => None,
    })
    .ok_or_else(|| "unlock the vault first".to_string())?;
    // Re-verify the old password instead of trusting the unlocked flag: a
    // stale UI state must not let anyone silently replace the master password.
    unwrap_dek(old, &meta.kdf, &meta.kdf_json, &meta.wrapped_dek)?;
    let kdf = KdfSpec::generate();
    let kdf_json = kdf.to_json()?;
    let wrapped = wrap_dek(new, &kdf, &kdf_json, &dek)?;
    let file = VaultFile {
        id: meta.id.clone(),
        wrapped_dek: wrapped,
        kdf,
        kdf_json,
        verify: meta.verify.clone(),
    };
    write_file(&meta_path()?, &file)?;
    with_state_mut(|s| {
        *s = State::Unlocked {
            meta: Meta {
                id: file.id,
                kdf: file.kdf,
                kdf_json: file.kdf_json,
                wrapped_dek: file.wrapped_dek,
                verify: file.verify,
            },
            dek: Zeroizing::new(dek),
        }
    });
    Ok(())
}

fn require_dek() -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    with_state(|s| match s {
        State::Unlocked { dek, .. } => Ok(dek.clone()),
        _ => Err("vault is locked; enter the master password first".into()),
    })
}

pub fn protect(field: Field, plain: &str) -> Result<String, String> {
    let dek = require_dek()?;
    Ok(format!("{V2}{}", seal_raw(&dek, &field.aad(), plain.as_bytes())?))
}

pub fn reveal(field: Field, stored: &str) -> Result<String, String> {
    with_state(|state| match state {
        State::Disabled => Ok(stored.to_string()),
        State::Locked(_) if !stored.starts_with(V2) => Ok(stored.to_string()),
        State::Locked(_) => Err("vault is locked; enter the master password first".into()),
        State::Unlocked { dek, .. } => {
            if let Some(body) = stored.strip_prefix(V2) {
                String::from_utf8(open_raw(dek, &field.aad(), body)?.to_vec())
                    .map_err(|_| "vault decryption produced invalid text".into())
            } else {
                // A file copied mid-migration can hold plaintext next to
                // ciphertext; refusing to read it would turn that into a
                // mysterious connection failure.
                Ok(stored.to_string())
            }
        }
    })
}

/// Add or replace one encrypted credential.
pub fn store(field: Field, account: &str, plain: &str) -> Result<(), String> {
    let value = protect(field, plain)?;
    let path = data_path()?;
    let mut file: CredFile = read_file(&path)?.unwrap_or_default();
    file.entries.insert(field.account_key(account), value);
    write_file(&path, &file)
}

pub fn load(field: Field, account: &str) -> Result<Option<String>, String> {
    let Some(file) = read_file::<CredFile>(&data_path()?)? else {
        return Ok(None);
    };
    match file.entries.get(&field.account_key(account)) {
        Some(v) => reveal(field, v).map(Some),
        None => Ok(None),
    }
}

pub fn remove(field: Field, account: &str) -> Result<(), String> {
    let path = data_path()?;
    let Some(mut file) = read_file::<CredFile>(&path)? else {
        return Ok(());
    };
    if file.entries.remove(&field.account_key(account)).is_some() {
        write_file(&path, &file)?;
    }
    Ok(())
}

/// Test-only: drop all in-memory state. Files on disk are untouched.
#[cfg(test)]
pub fn reset_for_test() {
    with_state_mut(|s| *s = State::Disabled);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> KdfSpec {
        KdfSpec::generate_with(64, 1, 1)
    }

    #[test]
    fn kdf_spec_roundtrips_through_json() {
        let s = tiny();
        assert_eq!(KdfSpec::from_json(&s.to_json().unwrap()).unwrap(), s);
    }

    #[test]
    fn fresh_specs_have_fresh_salts() {
        assert_ne!(tiny().salt, tiny().salt);
    }

    #[test]
    fn rejects_unknown_algorithm_and_bad_version() {
        let mut s = tiny();
        s.alg = "scrypt".into();
        assert!(s.derive("pw").is_err());
        let mut s = tiny();
        s.ver = 0x10;
        assert!(s.derive("pw").is_err());
    }

    #[test]
    fn dek_wrap_unwrap_and_master_password_check() {
        let kdf = tiny();
        let json = kdf.to_json().unwrap();
        let dek = new_dek();
        let wrapped = wrap_dek("hunter2", &kdf, &json, &dek).unwrap();
        assert_eq!(unwrap_dek("hunter2", &kdf, &json, &wrapped).unwrap().as_slice(), dek.as_slice());
        assert!(unwrap_dek("hunter3", &kdf, &json, &wrapped).is_err());
    }

    #[test]
    fn weakening_kdf_params_breaks_the_wrap() {
        let kdf = tiny();
        let json = kdf.to_json().unwrap();
        let wrapped = wrap_dek("hunter2", &kdf, &json, &new_dek()).unwrap();
        let mut weak = kdf.clone();
        weak.t += 1;
        assert!(unwrap_dek("hunter2", &weak, &weak.to_json().unwrap(), &wrapped).is_err());
    }

    #[test]
    fn kdf_json_must_be_preserved_verbatim() {
        let kdf = tiny();
        let json = kdf.to_json().unwrap();
        let wrapped = wrap_dek("hunter2", &kdf, &json, &new_dek()).unwrap();
        let pretty = serde_json::to_string_pretty(&kdf).unwrap();
        assert_ne!(pretty, json);
        assert!(unwrap_dek("hunter2", &kdf, &pretty, &wrapped).is_err());
    }

    #[test]
    fn verify_sentinel_accepts_only_its_own_dek() {
        let dek = new_dek();
        let sentinel = make_verify(&dek).unwrap();
        assert!(check_verify(&dek, &sentinel));
        assert!(!check_verify(&new_dek(), &sentinel));
        assert!(!check_verify(&dek, "not base64!!"));
    }

    #[test]
    fn aad_binds_the_field_kind() {
        let kdf = tiny();
        let json = kdf.to_json().unwrap();
        let dek = new_dek();
        let kek = kdf.derive("hunter2").unwrap();
        let ct = seal_raw(&kek, &Field::Passphrase.aad(), b"hunter2").unwrap();
        assert!(open_raw(&kek, &Field::Totp.aad(), &ct).is_err());
        assert_eq!(
            String::from_utf8(open_raw(&kek, &Field::Passphrase.aad(), &ct).unwrap().to_vec()).unwrap(),
            "hunter2"
        );
        let _ = (json, dek);
    }

    #[test]
    fn fresh_nonces_for_the_same_plaintext() {
        let kdf = tiny();
        let kek = kdf.derive("hunter2").unwrap();
        assert_ne!(
            seal_raw(&kek, &Field::Password.aad(), b"same").unwrap(),
            seal_raw(&kek, &Field::Password.aad(), b"same").unwrap()
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let kdf = tiny();
        let kek = kdf.derive("hunter2").unwrap();
        let blob = seal_raw(&kek, &Field::Password.aad(), b"hunter2").unwrap();
        let mut raw = b64().decode(&blob).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert!(open_raw(&kek, &Field::Password.aad(), &b64().encode(raw)).is_err());
    }

    /// The "config copied to another machine" flow, using only the metadata
    /// and a password in the user's head. File paths come from `Config`, so
    /// this test exercises the cryptographic part without touching real files.
    #[test]
    fn vault_reopens_from_stored_metadata_alone() {
        reset_for_test();
        let kdf = tiny();
        let json = kdf.to_json().unwrap();
        let dek = new_dek();
        let wrapped = wrap_dek("hunter2", &kdf, &json, &dek).unwrap();
        let sentinel = make_verify(&dek).unwrap();
        let ct = seal_raw(&dek, &Field::Password.aad(), b"s3cret").unwrap();

        // Machine 2: only the serialized metadata + the remembered password.
        let kdf2 = KdfSpec::from_json(&json).unwrap();
        let dek2 = unwrap_dek("hunter2", &kdf2, &json, &wrapped).unwrap();
        assert!(check_verify(&dek2, &sentinel));
        let plain = open_raw(&dek2, &Field::Password.aad(), &ct).unwrap();
        assert_eq!(plain.as_slice(), b"s3cret");
        assert!(unwrap_dek("wrong", &kdf2, &json, &wrapped).is_err());
    }
}
