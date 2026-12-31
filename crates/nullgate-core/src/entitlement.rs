use crate::auth::constant_time_eq;
use crate::compliance::hmac_sha256_hex;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Edition {
    #[default]
    Community,
    Enterprise,
}

impl Edition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Enterprise => "enterprise",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseConfig {
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default)]
    pub signing_secret_env: Option<String>,
    #[serde(default)]
    pub public_key_hex: Option<String>,
    #[serde(default)]
    pub public_key_env: Option<String>,
}

impl LicenseConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(k) = &self.key
            && k.trim().is_empty()
        {
            return Err("license.key cannot be empty when set".to_string());
        }
        if let Some(pk) = &self.public_key_hex {
            let trimmed = pk.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(
                    "license.public_key_hex must be a 64-character hex Ed25519 public key"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_key(&self) -> Option<String> {
        if let Some(k) = self.key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(k.to_string());
        }
        if let Some(env_var) = &self.key_env
            && let Ok(val) = std::env::var(env_var)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("NULLGATE_LICENSE_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    #[must_use]
    pub fn resolve_signing_secret(&self) -> Option<String> {
        if let Some(env_var) = &self.signing_secret_env
            && let Ok(val) = std::env::var(env_var)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("NULLGATE_LICENSE_SIGNING_SECRET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    #[must_use]
    pub fn resolve_public_key(&self) -> Option<String> {
        if let Some(pk) = self
            .public_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(pk.to_string());
        }
        if let Some(env_var) = &self.public_key_env
            && let Ok(val) = std::env::var(env_var)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("NULLGATE_LICENSE_PUBLIC_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementStatus {
    pub edition: Edition,
    pub valid: bool,
    pub organization: String,
    pub expires_unix: Option<u64>,
    pub features: Vec<String>,
    pub reason: Option<String>,
}

fn community_features() -> Vec<String> {
    vec![
        "universal_gateway".to_string(),
        "mcp_firewall".to_string(),
        "stateful_taint_guard".to_string(),
        "finops_core".to_string(),
        "audit_hash_chain".to_string(),
        "circuit_breaker".to_string(),
        "pii_standard".to_string(),
        "cloud_secrets".to_string(),
        "prompt_hardening".to_string(),
    ]
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_to_fixed<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(format!("expected {} hex characters, got {}", N * 2, trimmed.len()));
    }
    let mut out = [0u8; N];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "non-ascii hex input".to_string())?;
        out[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hex byte '{pair}'"))?;
    }
    Ok(out)
}

fn sanitize_org(organization: &str) -> String {
    organization
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

pub fn derive_ed25519_public_key_hex(private_key_hex: &str) -> Result<String, String> {
    let seed = hex_to_fixed::<32>(private_key_hex)?;
    let signing = SigningKey::from_bytes(&seed);
    Ok(bytes_to_hex(signing.verifying_key().as_bytes()))
}

pub fn sign_license_key_ed25519(
    edition: Edition,
    organization: &str,
    expires_unix: u64,
    features: &[&str],
    private_key_hex: &str,
) -> Result<String, String> {
    let seed = hex_to_fixed::<32>(private_key_hex)?;
    let signing = SigningKey::from_bytes(&seed);
    let clean_org = sanitize_org(organization);
    let feat_part = if features.is_empty() {
        "all".to_string()
    } else {
        features.join("+")
    };
    let payload = format!(
        "ng_lic_v2.{}.{}.{}.{}",
        edition.as_str(),
        clean_org,
        expires_unix,
        feat_part
    );
    let sig: Signature = signing.sign(payload.as_bytes());
    Ok(format!("{payload}.{}", bytes_to_hex(&sig.to_bytes())))
}

#[must_use]
pub fn sign_license_key(
    edition: Edition,
    organization: &str,
    expires_unix: u64,
    features: &[&str],
    signing_secret: &str,
) -> String {
    let clean_org = sanitize_org(organization);
    let feat_part = if features.is_empty() {
        "all".to_string()
    } else {
        features.join("+")
    };
    let payload = format!(
        "ng_lic_v1.{}.{}.{}.{}",
        edition.as_str(),
        clean_org,
        expires_unix,
        feat_part
    );
    let sig = hmac_sha256_hex(signing_secret.as_bytes(), payload.as_bytes());
    format!("{payload}.{sig}")
}

fn parse_common_claims<'a>(
    parts: &[&'a str],
) -> Result<(Edition, String, u64, String, &'a str), EntitlementStatus> {
    let edition = match parts[1] {
        "enterprise" => Edition::Enterprise,
        "community" => Edition::Community,
        _ => {
            return Err(EntitlementStatus {
                edition: Edition::Community,
                valid: false,
                organization: "unverified".to_string(),
                expires_unix: None,
                features: community_features(),
                reason: Some("unknown license edition".to_string()),
            });
        }
    };

    let org = parts[2].to_string();
    let Ok(expires_unix) = parts[3].parse::<u64>() else {
        return Err(EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: None,
            features: community_features(),
            reason: Some("invalid license expiration timestamp".to_string()),
        });
    };

    let payload = format!("{}.{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3], parts[4]);
    Ok((edition, org, expires_unix, payload, parts[4]))
}

fn finalize_verified_claims(
    edition: Edition,
    org: String,
    expires_unix: u64,
    raw_features: &str,
    now_unix: u64,
) -> EntitlementStatus {
    if now_unix > expires_unix {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("license key has expired".to_string()),
        };
    }

    let mut features = community_features();
    for feat in raw_features.split('+') {
        let f = feat.trim();
        if !f.is_empty() && !features.iter().any(|existing| existing == f) {
            features.push(f.to_string());
        }
    }

    EntitlementStatus {
        edition,
        valid: true,
        organization: org,
        expires_unix: Some(expires_unix),
        features,
        reason: None,
    }
}

#[must_use]
pub fn verify_license_key_ed25519_at(
    raw_token: &str,
    public_key_hex: &str,
    now_unix: u64,
) -> EntitlementStatus {
    let trimmed = raw_token.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 6 || parts[0] != "ng_lic_v2" {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: "unverified".to_string(),
            expires_unix: None,
            features: community_features(),
            reason: Some("malformed Ed25519 license key format".to_string()),
        };
    }

    let (edition, org, expires_unix, payload, raw_features) = match parse_common_claims(&parts) {
        Ok(c) => c,
        Err(status) => return status,
    };

    let Ok(pk_bytes) = hex_to_fixed::<32>(public_key_hex) else {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("invalid Ed25519 public key encoding".to_string()),
        };
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("invalid Ed25519 public key bytes".to_string()),
        };
    };
    let Ok(sig_bytes) = hex_to_fixed::<64>(parts[5]) else {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("malformed Ed25519 license signature".to_string()),
        };
    };
    let sig = Signature::from_bytes(&sig_bytes);

    if verifying_key.verify_strict(payload.as_bytes(), &sig).is_err() {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("invalid Ed25519 license signature".to_string()),
        };
    }

    finalize_verified_claims(edition, org, expires_unix, raw_features, now_unix)
}

#[must_use]
pub fn verify_license_key_at(
    raw_token: &str,
    signing_secret: &str,
    now_unix: u64,
) -> EntitlementStatus {
    let trimmed = raw_token.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 6 || parts[0] != "ng_lic_v1" {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: "unverified".to_string(),
            expires_unix: None,
            features: community_features(),
            reason: Some("malformed license key format".to_string()),
        };
    }

    let (edition, org, expires_unix, payload, raw_features) = match parse_common_claims(&parts) {
        Ok(c) => c,
        Err(status) => return status,
    };

    let expected_sig = hmac_sha256_hex(signing_secret.as_bytes(), payload.as_bytes());
    let provided_sig = parts[5].to_ascii_lowercase();

    if !constant_time_eq(expected_sig.as_bytes(), provided_sig.as_bytes()) {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: org,
            expires_unix: Some(expires_unix),
            features: community_features(),
            reason: Some("invalid license HMAC signature".to_string()),
        };
    }

    finalize_verified_claims(edition, org, expires_unix, raw_features, now_unix)
}

#[must_use]
pub fn evaluate_entitlement(cfg: Option<&LicenseConfig>) -> EntitlementStatus {
    let default_cfg = LicenseConfig::default();
    let active_cfg = cfg.unwrap_or(&default_cfg);
    let Some(token) = active_cfg.resolve_key() else {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: true,
            organization: "community-open-source".to_string(),
            expires_unix: None,
            features: community_features(),
            reason: None,
        };
    };

    if token.starts_with("ng_lic_v2.") {
        let Some(public_key_hex) = active_cfg.resolve_public_key() else {
            return EntitlementStatus {
                edition: Edition::Community,
                valid: false,
                organization: "unverified".to_string(),
                expires_unix: None,
                features: community_features(),
                reason: Some("Ed25519 license key configured without public key".to_string()),
            };
        };
        return verify_license_key_ed25519_at(&token, &public_key_hex, now_unix_secs());
    }

    let Some(secret) = active_cfg.resolve_signing_secret() else {
        return EntitlementStatus {
            edition: Edition::Community,
            valid: false,
            organization: "unverified".to_string(),
            expires_unix: None,
            features: community_features(),
            reason: Some("license key configured without signing secret".to_string()),
        };
    };

    verify_license_key_at(&token, &secret, now_unix_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_enterprise_license_key_with_expiry_and_tamper_checks() {
        let secret = "nullgate-enterprise-signing-secret";
        let now = 1_800_000_000;
        let expires = now + 86_400 * 365;
        let token = sign_license_key(
            Edition::Enterprise,
            "acme-fintech",
            expires,
            &["hipaa_phi", "pci_dss", "audit_export", "cluster_pg_redis"],
            secret,
        );

        let ok = verify_license_key_at(&token, secret, now);
        assert!(ok.valid);
        assert_eq!(ok.edition, Edition::Enterprise);
        assert_eq!(ok.organization, "acme-fintech");
        assert!(ok.features.contains(&"hipaa_phi".to_string()));
        assert!(ok.features.contains(&"cluster_pg_redis".to_string()));

        let expired = verify_license_key_at(&token, secret, expires + 1);
        assert!(!expired.valid);
        assert_eq!(expired.edition, Edition::Community);

        let tampered = token.replace("acme-fintech", "evil-corp");
        let bad = verify_license_key_at(&tampered, secret, now);
        assert!(!bad.valid);
        assert_eq!(bad.edition, Edition::Community);
    }

    #[test]
    fn signs_and_verifies_asymmetric_ed25519_enterprise_license_offline() {
        let priv_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let pub_hex = derive_ed25519_public_key_hex(priv_hex).expect("derive pubkey");
        let other_pub = derive_ed25519_public_key_hex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        )
        .expect("other pubkey");

        let now = 1_800_000_000;
        let expires = now + 86_400 * 365;
        let token = sign_license_key_ed25519(
            Edition::Enterprise,
            "global-bank",
            expires,
            &["hipaa_phi", "pci_dss", "cluster_pg_redis"],
            priv_hex,
        )
        .expect("sign ed25519");
        assert!(token.starts_with("ng_lic_v2."));

        let ok = verify_license_key_ed25519_at(&token, &pub_hex, now);
        assert!(ok.valid);
        assert_eq!(ok.edition, Edition::Enterprise);
        assert_eq!(ok.organization, "global-bank");
        assert!(ok.features.contains(&"cluster_pg_redis".to_string()));

        let wrong_key = verify_license_key_ed25519_at(&token, &other_pub, now);
        assert!(!wrong_key.valid);
        assert_eq!(wrong_key.edition, Edition::Community);

        let tampered = token.replace("global-bank", "forged-bank");
        let bad = verify_license_key_ed25519_at(&tampered, &pub_hex, now);
        assert!(!bad.valid);

        let expired = verify_license_key_ed25519_at(&token, &pub_hex, expires + 10);
        assert!(!expired.valid);
    }

    #[test]
    fn defaults_to_valid_community_edition_without_license() {
        let status = evaluate_entitlement(None);
        assert_eq!(status.edition, Edition::Community);
        assert!(status.valid);
        assert!(status.features.contains(&"universal_gateway".to_string()));
    }
}
