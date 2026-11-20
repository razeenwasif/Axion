//! Vault security health audit: weak/reused passwords, missing 2FA, expiring cards/IDs/API keys.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::generator::{score_password, StrengthTier};
use crate::{unix_ms, ItemPayload, Vault};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    WeakPassword,
    ReusedPassword,
    MissingTwoFactor,
    ExpiringSoon,
    Expired,
    OldPassword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthFinding {
    pub item_id: String,
    pub item_title: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthReport {
    pub score: u8,
    pub total_items: usize,
    pub total_logins: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub missing_2fa_count: usize,
    pub expiring_count: usize,
    pub old_count: usize,
    pub findings: Vec<HealthFinding>,
}

pub fn analyze(vault: &Vault) -> HealthReport {
    let now = unix_ms();
    let one_year_ms: u64 = 365 * 24 * 60 * 60 * 1000;
    let (cur_year, cur_month) = current_year_month(now);

    let active: Vec<_> = vault.active_items().collect();
    let mut findings = Vec::new();
    let mut pw_hashes: HashMap<[u8; 32], Vec<(String, String)>> = HashMap::new();
    let mut total_logins = 0usize;
    let mut weak_count = 0usize;
    let mut missing_2fa_count = 0usize;
    let mut expiring_count = 0usize;
    let mut old_count = 0usize;

    for item in &active {
        match &item.payload {
            ItemPayload::Login(l) => {
                total_logins += 1;
                if !l.password.is_empty() {
                    let s = score_password(&l.password);
                    if matches!(s.tier, StrengthTier::Weak | StrengthTier::Fair) {
                        weak_count += 1;
                        findings.push(HealthFinding {
                            item_id: item.id.clone(),
                            item_title: item.title.clone(),
                            kind: FindingKind::WeakPassword,
                            severity: if s.tier == StrengthTier::Weak {
                                Severity::Critical
                            } else {
                                Severity::Warning
                            },
                            message: format!(
                                "Low password entropy ({:.0} bits) — rotate to a generated password.",
                                s.entropy_bits
                            ),
                        });
                    }
                    let mut h = Sha256::new();
                    h.update(l.password.as_bytes());
                    let digest: [u8; 32] = h.finalize().into();
                    pw_hashes
                        .entry(digest)
                        .or_default()
                        .push((item.id.clone(), item.title.clone()));
                }
                if !item.has_totp() {
                    missing_2fa_count += 1;
                    findings.push(HealthFinding {
                        item_id: item.id.clone(),
                        item_title: item.title.clone(),
                        kind: FindingKind::MissingTwoFactor,
                        severity: Severity::Info,
                        message: "No TOTP 2FA secret saved for this login.".into(),
                    });
                }
                if item.updated_ms > 0 && now.saturating_sub(item.updated_ms) > one_year_ms {
                    old_count += 1;
                    findings.push(HealthFinding {
                        item_id: item.id.clone(),
                        item_title: item.title.clone(),
                        kind: FindingKind::OldPassword,
                        severity: Severity::Info,
                        message: "Password hasn't been rotated in over a year.".into(),
                    });
                }
            }
            ItemPayload::Card(c) => {
                if let (Ok(m), Ok(mut y)) = (
                    c.exp_month.trim().parse::<u32>(),
                    c.exp_year.trim().parse::<u32>(),
                ) {
                    if y < 100 {
                        y += 2000;
                    }
                    if (1..=12).contains(&m) {
                        let months_left = (y as i32 - cur_year as i32) * 12 + (m as i32 - cur_month as i32);
                        if months_left < 0 {
                            expiring_count += 1;
                            findings.push(HealthFinding {
                                item_id: item.id.clone(),
                                item_title: item.title.clone(),
                                kind: FindingKind::Expired,
                                severity: Severity::Warning,
                                message: format!("Card expired {:02}/{}.", m, y),
                            });
                        } else if months_left <= 3 {
                            expiring_count += 1;
                            findings.push(HealthFinding {
                                item_id: item.id.clone(),
                                item_title: item.title.clone(),
                                kind: FindingKind::ExpiringSoon,
                                severity: Severity::Warning,
                                message: format!("Card expires soon ({:02}/{}).", m, y),
                            });
                        }
                    }
                }
            }
            ItemPayload::Identity(i) => {
                check_iso_date_expiry(
                    &i.expiry_date,
                    cur_year,
                    cur_month,
                    &item.id,
                    &item.title,
                    "Document",
                    &mut expiring_count,
                    &mut findings,
                );
            }
            ItemPayload::ApiKey(a) => {
                check_iso_date_expiry(
                    &a.expires_at,
                    cur_year,
                    cur_month,
                    &item.id,
                    &item.title,
                    "API key",
                    &mut expiring_count,
                    &mut findings,
                );
            }
            _ => {}
        }
    }

    let mut reused_count = 0usize;
    for group in pw_hashes.values() {
        if group.len() > 1 {
            reused_count += group.len();
            for (id, title) in group {
                findings.push(HealthFinding {
                    item_id: id.clone(),
                    item_title: title.clone(),
                    kind: FindingKind::ReusedPassword,
                    severity: Severity::Critical,
                    message: format!(
                        "Password is shared across {} logins — make each account unique.",
                        group.len()
                    ),
                });
            }
        }
    }

    findings.sort_by_key(|f| match f.severity {
        Severity::Critical => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    });

    let score = if active.is_empty() {
        100
    } else {
        let mut penalty = 0.0_f64;
        penalty += (weak_count as f64) * 10.0;
        penalty += (reused_count as f64) * 12.0;
        penalty += (expiring_count as f64) * 6.0;
        penalty += (old_count as f64) * 2.0;
        if total_logins > 0 {
            let ratio = missing_2fa_count as f64 / total_logins as f64;
            penalty += ratio * 12.0;
        }
        (100.0 - penalty).round().clamp(10.0, 100.0) as u8
    };

    HealthReport {
        score,
        total_items: active.len(),
        total_logins,
        weak_count,
        reused_count,
        missing_2fa_count,
        expiring_count,
        old_count,
        findings,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_iso_date_expiry(
    date_str: &str,
    cur_year: u32,
    cur_month: u32,
    item_id: &str,
    item_title: &str,
    label: &str,
    expiring_count: &mut usize,
    findings: &mut Vec<HealthFinding>,
) {
    let parts: Vec<&str> = date_str.trim().split('-').collect();
    if parts.len() >= 2 {
        if let (Ok(y), Ok(m)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
            if (1..=12).contains(&m) {
                let months_left = (y as i32 - cur_year as i32) * 12 + (m as i32 - cur_month as i32);
                if months_left < 0 {
                    *expiring_count += 1;
                    findings.push(HealthFinding {
                        item_id: item_id.to_string(),
                        item_title: item_title.to_string(),
                        kind: FindingKind::Expired,
                        severity: Severity::Warning,
                        message: format!("{label} expired on {date_str}."),
                    });
                } else if months_left <= 3 {
                    *expiring_count += 1;
                    findings.push(HealthFinding {
                        item_id: item_id.to_string(),
                        item_title: item_title.to_string(),
                        kind: FindingKind::ExpiringSoon,
                        severity: Severity::Warning,
                        message: format!("{label} expires soon ({date_str})."),
                    });
                }
            }
        }
    }
}

/// Approximate UTC year & month from epoch ms (Howard Hinnant's civil calendar algorithm).
fn current_year_month(epoch_ms: u64) -> (u32, u32) {
    let days = (epoch_ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as u32, m as u32)
}
