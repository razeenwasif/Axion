//! Pure-Rust RFC 6238 TOTP & `otpauth://` URI parser.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::VaultError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug)]
pub struct TotpSpec {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

/// Parse either an `otpauth://totp/...` URI or a bare Base32 secret.
pub fn parse_totp(input: &str) -> Result<TotpSpec, VaultError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(VaultError::Totp("empty TOTP secret".into()));
    }
    if let Some(rest) = trimmed.strip_prefix("otpauth://") {
        let (kind, rest) = rest
            .split_once('/')
            .ok_or_else(|| VaultError::Totp("invalid otpauth URI".into()))?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(VaultError::Totp(format!("unsupported otpauth type: {kind}")));
        }
        let query = rest
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| VaultError::Totp("otpauth URI missing query".into()))?;
        let mut secret_str = None;
        let mut digits: u32 = 6;
        let mut period: u64 = 30;
        let mut algorithm = TotpAlgorithm::Sha1;

        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret_str = Some(v),
                "digits" => {
                    if let Ok(d) = v.parse::<u32>() {
                        if (6..=8).contains(&d) {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        if p > 0 {
                            period = p;
                        }
                    }
                }
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        _ => TotpAlgorithm::Sha1,
                    };
                }
                _ => {}
            }
        }
        let secret_b32 =
            secret_str.ok_or_else(|| VaultError::Totp("otpauth URI missing secret".into()))?;
        let secret = decode_base32(&secret_b32)?;
        return Ok(TotpSpec {
            secret,
            digits,
            period,
            algorithm,
        });
    }

    let secret = decode_base32(trimmed)?;
    Ok(TotpSpec {
        secret,
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    })
}

pub fn generate_now(input: &str) -> Result<TotpCode, VaultError> {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    generate_at(input, unix_secs)
}

pub fn generate_at(input: &str, unix_secs: u64) -> Result<TotpCode, VaultError> {
    let spec = parse_totp(input)?;
    let counter = unix_secs / spec.period;
    let remaining = spec.period - (unix_secs % spec.period);
    let msg = counter.to_be_bytes();

    let digest: Vec<u8> = match spec.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(&spec.secret).map_err(|_| VaultError::Crypto)?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&spec.secret).map_err(|_| VaultError::Crypto)?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(&spec.secret).map_err(|_| VaultError::Crypto)?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u32.pow(spec.digits);
    let code = format!("{:0width$}", binary % modulo, width = spec.digits as usize);
    Ok(TotpCode {
        code,
        period: spec.period,
        remaining,
    })
}

fn decode_base32(input: &str) -> Result<Vec<u8>, VaultError> {
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out = Vec::new();
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err(VaultError::Totp(format!("invalid Base32 character: {ch}"))),
        };
        bits = (bits << 5) | u32::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(VaultError::Totp("empty decoded TOTP secret".into()));
    }
    Ok(out)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        // RFC 6238 test secret "12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
        let code = generate_at(uri, 59).unwrap();
        assert_eq!(code.code, "94287082");
        assert_eq!(code.remaining, 1);
    }

    #[test]
    fn bare_base32_works() {
        let code = generate_at("JBSWY3DPEHPK3PXP", 1_700_000_000).unwrap();
        assert_eq!(code.code.len(), 6);
        assert!(code.remaining >= 1 && code.remaining <= 30);
    }
}
