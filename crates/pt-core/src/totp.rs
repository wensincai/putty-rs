//! RFC 6238 TOTP for keyboard-interactive authentication.
//!
//! The algorithm itself is ~30 lines over `hmac`/`sha1`, so it is implemented
//! here rather than pulling in another crate. What actually matters is the
//! timing policy in [`TotpAutofill`]: a code computed with three seconds left
//! may expire in transit, and a code already consumed by the server must never
//! be sent twice just because the client re-tried keyboard-interactive.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};

/// Below this many seconds of validity, wait for the next step instead.
const MIN_REMAINING: u64 = 3;
const NO_STEP: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub struct TotpConfig {
    key: Vec<u8>,
    digits: u32,
    period: u64,
    algorithm: Algorithm,
}

impl TotpConfig {
    pub fn code_at(&self, unix_secs: u64) -> String {
        hotp(self.algorithm, &self.key, unix_secs / self.period, self.digits)
    }

    pub fn period(&self) -> u64 {
        self.period
    }
}

/// Accept both a bare base32 secret and an `otpauth://totp/...` URI exported
/// by authenticator apps. Google Authenticator's bulk `otpauth-migration://`
/// QR code is a protobuf bundle rather than one secret, so reject it with an
/// actionable message instead of a confusing base32 error.
pub fn parse_secret(input: &str) -> Result<TotpConfig, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("TOTP seed is empty".into());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("otpauth-migration://") {
        return Err(
            "this is a Google Authenticator bulk-export QR code, which bundles several \
             accounts. Use \"Add manually\" to view one account's base32 key and paste that here."
                .into(),
        );
    }
    if lower.starts_with("otpauth://") {
        return parse_uri(raw);
    }
    Ok(TotpConfig {
        key: decode_base32(raw)?,
        digits: 6,
        period: 30,
        algorithm: Algorithm::Sha1,
    })
}

fn parse_uri(uri: &str) -> Result<TotpConfig, String> {
    if !uri.to_ascii_lowercase().starts_with("otpauth://totp/") {
        return Err("only otpauth://totp/ links are supported (HOTP is not time-based)".into());
    }
    let query = uri.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut secret = None;
    let mut digits = 6u32;
    let mut period = 30u64;
    let mut algorithm = Algorithm::Sha1;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(v.to_string()),
            "digits" => digits = v.parse().unwrap_or(6),
            "period" => period = v.parse().unwrap_or(30),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    other => return Err(format!("unsupported TOTP algorithm: {other}")),
                };
            }
            _ => {}
        }
    }
    let secret = secret.ok_or("the otpauth link has no secret= parameter".to_string())?;
    Ok(TotpConfig {
        key: decode_base32(&secret)?,
        digits: digits.clamp(6, 8),
        period: if period == 0 { 30 } else { period.clamp(5, 300) },
        algorithm,
    })
}

/// Hand-copied seeds often have spaces, dashes, lowercase, or stray padding.
fn decode_base32(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .flat_map(|c| c.to_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err("TOTP seed is empty".into());
    }
    let key = data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).map_err(|_| {
        "the seed is not valid base32: only A-Z and 2-7 are allowed (do not confuse 0/1/8 \
         with O/I/B)"
            .to_string()
    })?;
    if key.is_empty() {
        return Err("TOTP seed is empty".into());
    }
    Ok(key)
}

/// RFC 4226 HOTP: HMAC → dynamic truncation → modulo.
fn hotp(algo: Algorithm, key: &[u8], counter: u64, digits: u32) -> String {
    macro_rules! digest {
        ($d:ty) => {{
            let mut m = Hmac::<$d>::new_from_slice(key).expect("HMAC accepts keys of any length");
            m.update(&counter.to_be_bytes());
            m.finalize().into_bytes().to_vec()
        }};
    }
    let d = match algo {
        Algorithm::Sha1 => digest!(sha1::Sha1),
        Algorithm::Sha256 => digest!(sha2::Sha256),
        Algorithm::Sha512 => digest!(sha2::Sha512),
    };
    let offset = (d[d.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([d[offset] & 0x7f, d[offset + 1], d[offset + 2], d[offset + 3]]);
    format!("{:0>width$}", bin % 10u32.pow(digits), width = digits as usize)
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// State for one connection attempt. The same instance must be shared across
/// every keyboard-interactive round (and across a reconnect retry), because
/// both the auto-submit latch and the used time step are connection-wide.
pub struct TotpAutofill {
    cfg: TotpConfig,
    auto: AtomicBool,
    last_step: AtomicU64,
}

impl TotpAutofill {
    pub fn new(cfg: TotpConfig) -> Self {
        Self {
            cfg,
            auto: AtomicBool::new(true),
            last_step: AtomicU64::new(NO_STEP),
        }
    }

    pub fn auto_submit(&self) -> bool {
        self.auto.load(Ordering::Relaxed)
    }

    /// Irreversible for this connection: a rejected code means either a wrong
    /// seed or clock skew, and retrying automatically only burns login attempts.
    pub fn disable_auto(&self) {
        self.auto.store(false, Ordering::Relaxed);
    }

    /// Pure timing decision, split out so tests can use synthetic timestamps.
    fn wait_secs(&self, now: u64) -> Option<u64> {
        let period = self.cfg.period;
        let remaining = period - (now % period);
        let used = self.last_step.load(Ordering::Relaxed) == now / period;
        if used || remaining < MIN_REMAINING {
            Some(remaining + 1)
        } else {
            None
        }
    }

    /// Compute a usable code, waiting for the next step when the current one
    /// is nearly expired or its code was already sent.
    pub async fn next_code(&self) -> String {
        let mut now = now_secs();
        if let Some(wait) = self.wait_secs(now) {
            tracing::debug!(wait, "waiting for the next TOTP window");
            tokio::time::sleep(Duration::from_secs(wait)).await;
            now = now_secs();
        }
        self.last_step.store(now / self.cfg.period, Ordering::Relaxed);
        self.cfg.code_at(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector_key(algo: Algorithm) -> Vec<u8> {
        let seed = b"12345678901234567890";
        let len = match algo {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
            Algorithm::Sha512 => 64,
        };
        seed.iter().cycle().take(len).copied().collect()
    }

    fn cfg(algo: Algorithm) -> TotpConfig {
        TotpConfig { key: vector_key(algo), digits: 8, period: 30, algorithm: algo }
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        let c = cfg(Algorithm::Sha1);
        assert_eq!(c.code_at(59), "94287082");
        assert_eq!(c.code_at(1111111109), "07081804");
        assert_eq!(c.code_at(1111111111), "14050471");
        assert_eq!(c.code_at(1234567890), "89005924");
        assert_eq!(c.code_at(2000000000), "69279037");
        assert_eq!(c.code_at(20000000000), "65353130");
    }

    #[test]
    fn rfc6238_sha256_vectors() {
        let c = cfg(Algorithm::Sha256);
        assert_eq!(c.code_at(59), "46119246");
        assert_eq!(c.code_at(1111111109), "68084774");
        assert_eq!(c.code_at(2000000000), "90698825");
    }

    #[test]
    fn rfc6238_sha512_vectors() {
        let c = cfg(Algorithm::Sha512);
        assert_eq!(c.code_at(59), "90693936");
        assert_eq!(c.code_at(1111111109), "25091201");
        assert_eq!(c.code_at(2000000000), "38618901");
    }

    #[test]
    fn six_digits_is_suffix_of_eight() {
        let mut c = cfg(Algorithm::Sha1);
        let eight = c.code_at(59);
        c.digits = 6;
        assert_eq!(c.code_at(59), eight[2..]);
    }

    #[test]
    fn parses_bare_base32_leniently() {
        let canonical = parse_secret("JBSWY3DPEHPK3PXP").unwrap().key;
        for v in [
            "jbswy3dpehpk3pxp",
            "JBSW Y3DP EHPK 3PXP",
            "JBSW-Y3DP-EHPK-3PXP",
            "  JBSWY3DPEHPK3PXP==",
        ] {
            assert_eq!(parse_secret(v).unwrap().key, canonical, "{v}");
        }
    }

    #[test]
    fn rejects_bad_seeds() {
        assert!(parse_secret("JBSW01PX").is_err());
        assert!(parse_secret("").is_err());
        assert!(parse_secret("otpauth-migration://offline?data=Ch0K").is_err());
        assert!(parse_secret("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
    }

    #[test]
    fn parses_otpauth_uri_with_params() {
        let c = parse_secret(
            "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP\
             &issuer=ACME&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!((c.digits, c.period, c.algorithm), (8, 60, Algorithm::Sha256));
        assert_eq!(c.key, parse_secret("JBSWY3DPEHPK3PXP").unwrap().key);
        let d = parse_secret("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!((d.digits, d.period, d.algorithm), (6, 30, Algorithm::Sha1));
    }

    #[test]
    fn clamps_out_of_range_params() {
        let c = parse_secret("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10&period=0").unwrap();
        assert_eq!((c.digits, c.period), (8, 30));
    }

    #[test]
    fn autofill_starts_auto_and_latches_off() {
        let a = TotpAutofill::new(parse_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert!(a.auto_submit());
        a.disable_auto();
        a.disable_auto();
        assert!(!a.auto_submit());
    }

    #[test]
    fn timing_waits_only_when_needed() {
        let a = TotpAutofill::new(parse_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(a.wait_secs(1000), None); // 20 seconds left
        assert_eq!(a.wait_secs(1017), None); // exactly 3, still fine
        assert_eq!(a.wait_secs(1018), Some(3));
        assert_eq!(a.wait_secs(1019), Some(2));
    }

    #[test]
    fn never_reuses_a_time_step() {
        let a = TotpAutofill::new(parse_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(a.wait_secs(1000), None);
        a.last_step.store(1000 / 30, Ordering::Relaxed);
        assert_eq!(a.wait_secs(1000), Some(21));
        assert_eq!(a.wait_secs(1030), None);
    }
}
