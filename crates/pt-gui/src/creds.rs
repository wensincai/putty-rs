//! Secret storage with two backends.
//!
//! By default secrets live in the OS credential store (Windows Credential
//! Manager or macOS Keychain, both per-user) instead of `sessions.json`,
//! which is plaintext. That is convenient but machine-bound: copy the
//! config to another machine and none of the secrets open.
//!
//! When the master-password vault is enabled, this module switches to the
//! encrypted file in `pt_core::vault` instead. Enabling migrates every
//! credential already in the credential store into the vault and removes the
//! original, so there is never a plaintext copy left behind.

use base64::Engine as _;
use keyring::Entry;
use pt_core::vault::{self, Field};

const SERVICE: &str = "pt-rs";
/// Separate service for the vault's DEK, so a session password can never be
/// mistaken for the key that unlocks all of them.
const VAULT_SERVICE: &str = "pt-rs-vault";
const VAULT_DEK_ACCOUNT: &str = "dek";

/// Account name for a session's login password (kept for readability).
pub const fn login_account(target: &str) -> &str {
    target
}

/// Account name for a proxy password. Separate from the login password so
/// rotating one never clobbers the other.
pub fn proxy_account(target: &str) -> String {
    format!("proxy:{target}")
}

/// Account name for an encrypted private key's passphrase.
pub fn key_account(target: &str) -> String {
    format!("key:{target}")
}

/// Account name for a TOTP seed.
pub fn totp_account(target: &str) -> String {
    format!("totp:{target}")
}

fn entry(target: &str) -> Option<Entry> {
    Entry::new(SERVICE, target).ok()
}

/// Fetch one secret, from whichever backend is currently active.
pub fn get(field: Field, account: &str) -> Option<String> {
    if vault::is_enabled() {
        return vault::load(field, account).ok().flatten();
    }
    let e = entry(account)?;
    match e.get_password() {
        Ok(p) if !p.is_empty() => Some(p),
        _ => None,
    }
}

/// Store one secret, again in whichever backend is active.
pub fn set(field: Field, account: &str, secret: &str) -> Result<(), String> {
    if vault::is_enabled() {
        return vault::store(field, account, secret);
    }
    let e = entry(account).ok_or("cannot open the credential store")?;
    e.set_password(secret).map_err(|e| e.to_string())
}

/// Remove a secret from both backends. Removing from the inactive one makes
/// "disable vault later" and "delete session" behave the same way.
pub fn delete(field: Field, account: &str) {
    if vault::is_enabled() {
        let _ = vault::remove(field, account);
    }
    if let Some(e) = entry(account) {
        let _ = e.delete_credential();
    }
}

/// Move every credential of these session targets from the credential store
/// into the freshly created vault, deleting the original on success. Returns
/// the number of secrets migrated.
pub fn migrate_to_vault(targets: &[String]) -> Result<usize, String> {
    let mut migrated = 0;
    for t in targets {
        let accounts = [
            (Field::Password, login_account(t).to_string()),
            (Field::Password, proxy_account(t)),
            (Field::Passphrase, key_account(t)),
            (Field::Totp, totp_account(t)),
        ];
        for (field, account) in accounts {
            let Some(e) = entry(&account) else { continue };
            let Ok(value) = e.get_password() else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            vault::store(field, &account, &value)?;
            let _ = e.delete_credential();
            migrated += 1;
        }
    }
    Ok(migrated)
}

// ——— "remember this vault on this machine" ———

/// Store a copy of the DEK in the credential store. Only the DEK, not the
/// master password or the KEK: rotating the master password leaves this entry
/// valid, and startup skips Argon2 entirely.
///
/// The trade-off is real: anyone who can read this user's credential store
/// now has every vault secret. Off by default, and the UI says so.
pub fn vault_dek_save(dek: [u8; 32]) -> Result<(), String> {
    let entry = Entry::new(VAULT_SERVICE, VAULT_DEK_ACCOUNT)
        .map_err(|e| format!("cannot access the credential store: {e}"))?;
    let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, dek);
    entry
        .set_password(&text)
        .map_err(|e| format!("cannot remember the vault key: {e}"))
}

pub fn vault_dek_load() -> Option<[u8; 32]> {
    let entry = Entry::new(VAULT_SERVICE, VAULT_DEK_ACCOUNT).ok()?;
    let text = entry.get_password().ok()?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()?;
    raw.try_into().ok()
}

pub fn vault_dek_forget() {
    if let Ok(entry) = Entry::new(VAULT_SERVICE, VAULT_DEK_ACCOUNT) {
        let _ = entry.delete_credential();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names_are_distinct() {
        let t = "alice@example";
        assert_ne!(login_account(t), proxy_account(t));
        assert_ne!(login_account(t), key_account(t));
        assert_ne!(proxy_account(t), key_account(t));
        assert_ne!(totp_account(t), key_account(t));
    }

    #[test]
    fn set_get_delete_roundtrip() {
        let target = "pt-rs-selftest";
        delete(Field::Password, target);
        assert_eq!(get(Field::Password, target), None);
        set(Field::Password, target, "s3cret").expect("set_password");
        assert_eq!(get(Field::Password, target).as_deref(), Some("s3cret"));
        set(Field::Password, target, "rotated").expect("overwrite");
        assert_eq!(get(Field::Password, target).as_deref(), Some("rotated"));
        delete(Field::Password, target);
        assert_eq!(get(Field::Password, target), None);
    }
}
