use crate::{CanonicalSegment, SegmentRole, Severity, ThreatFinding, Verdict};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn default_true() -> bool {
    true
}

const fn default_severity() -> Severity {
    Severity::High
}

const fn default_action() -> Verdict {
    Verdict::Block
}

const fn default_confidence() -> f32 {
    0.90
}

fn default_redact_with() -> String {
    "[REDACTED_BY_NULLGATE]".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomRuleConfig {
    pub id: String,
    pub category: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default = "default_action")]
    pub action: Verdict,
    #[serde(default = "default_confidence")]
    pub confidence: f32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub apply_to_system: bool,
    #[serde(default)]
    pub roles: Vec<SegmentRole>,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "default_redact_with")]
    pub redact_with: String,
    #[serde(default)]
    pub mask_evidence: bool,
}

#[derive(Debug)]
struct CompiledCustomRule {
    id: String,
    category: String,
    severity: Severity,
    action: Verdict,
    confidence: f32,
    apply_to_system: bool,
    roles: Vec<SegmentRole>,
    regexes: Vec<Regex>,
    redact_with: String,
    mask_evidence: bool,
}

impl CompiledCustomRule {
    fn from_config(cfg: &CustomRuleConfig) -> Result<Self, String> {
        if cfg.id.trim().is_empty() {
            return Err("custom rule id cannot be empty".to_string());
        }
        let mut regexes = Vec::with_capacity(cfg.patterns.len() + cfg.keywords.len());
        for pat in &cfg.patterns {
            let compiled = Regex::new(pat).map_err(|err| {
                format!("invalid regex in rule '{}': {} ({err})", cfg.id, pat)
            })?;
            regexes.push(compiled);
        }
        for kw in &cfg.keywords {
            let trimmed = kw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let escaped = format!("(?i){}", regex::escape(trimmed));
            let compiled = Regex::new(&escaped).map_err(|err| {
                format!("invalid keyword in rule '{}': {} ({err})", cfg.id, kw)
            })?;
            regexes.push(compiled);
        }
        if regexes.is_empty() {
            return Err(format!(
                "custom rule '{}' must define at least one pattern or keyword",
                cfg.id
            ));
        }

        let category_lower = cfg.category.to_ascii_lowercase();
        let mask_evidence = cfg.mask_evidence
            || category_lower.contains("secret")
            || category_lower.contains("pii")
            || category_lower.contains("credential")
            || category_lower.contains("token");

        Ok(Self {
            id: cfg.id.clone(),
            category: cfg.category.clone(),
            severity: cfg.severity,
            action: cfg.action,
            confidence: cfg.confidence.clamp(0.0, 1.0),
            apply_to_system: cfg.apply_to_system,
            roles: cfg.roles.clone(),
            regexes,
            redact_with: cfg.redact_with.clone(),
            mask_evidence,
        })
    }

    fn applies_to(&self, role: SegmentRole) -> bool {
        if role == SegmentRole::System && !self.apply_to_system {
            return false;
        }
        if !self.roles.is_empty() && !self.roles.contains(&role) {
            return false;
        }
        true
    }
}

#[derive(Debug, Default)]
pub struct CompiledRuleSet {
    rules: Vec<CompiledCustomRule>,
    default_actions: HashMap<String, Verdict>,
}

fn passes_luhn(candidate: &str) -> bool {
    let mut digits = Vec::with_capacity(19);
    for b in candidate.bytes() {
        if b.is_ascii_digit() {
            digits.push(u32::from(b - b'0'));
        } else if b != b' ' && b != b'-' {
            return false;
        }
    }
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        if !idx.is_multiple_of(2) {
            let doubled = d * 2;
            sum += if doubled > 9 { doubled - 9 } else { doubled };
        } else {
            sum += d;
        }
    }
    sum.is_multiple_of(10)
}

fn passes_iban_mod97(candidate: &str) -> bool {
    let cleaned: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    let bytes = cleaned.as_bytes();
    if !(bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(bytes[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn match_is_valid(rule_id: &str, matched: &str) -> bool {
    match rule_id {
        "NG-PACK-PII-003" => passes_luhn(matched),
        "NG-PACK-PCI-002" => passes_iban_mod97(matched),
        _ => true,
    }
}

impl CompiledRuleSet {
    pub fn compile(
        rule_packs: &[String],
        custom_rules: &[CustomRuleConfig],
    ) -> Result<Self, String> {
        let mut all_configs = Vec::new();
        for pack in rule_packs {
            all_configs.extend(builtin_pack_rules(pack)?);
        }
        all_configs.extend(custom_rules.iter().cloned());

        let mut rules = Vec::new();
        let mut default_actions = HashMap::new();
        for cfg in &all_configs {
            if !cfg.enabled {
                continue;
            }
            let compiled = CompiledCustomRule::from_config(cfg)?;
            default_actions.insert(compiled.id.clone(), compiled.action);
            rules.push(compiled);
        }

        Ok(Self {
            rules,
            default_actions,
        })
    }

    #[must_use]
    pub fn default_action_for(&self, rule_id: &str) -> Option<Verdict> {
        self.default_actions.get(rule_id).copied()
    }

    pub fn evaluate_segment(&self, segment: &CanonicalSegment, findings: &mut Vec<ThreatFinding>) {
        if self.rules.is_empty() {
            return;
        }
        let input = segment.text.as_str();
        for rule in &self.rules {
            if !rule.applies_to(segment.role) {
                continue;
            }
            for re in &rule.regexes {
                if let Some(m) = re
                    .find_iter(input)
                    .find(|m| match_is_valid(&rule.id, m.as_str()))
                {
                    let evidence = if rule.mask_evidence {
                        rule.redact_with.clone()
                    } else {
                        m.as_str().to_string()
                    };
                    findings.push(ThreatFinding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        severity: rule.severity,
                        confidence: rule.confidence,
                        evidence,
                    });
                    break;
                }
            }
        }
    }

    #[must_use]
    pub fn redact_text<F>(&self, input: &str, action_for: F) -> String
    where
        F: Fn(&str, Severity) -> Verdict,
    {
        if self.rules.is_empty() {
            return input.to_string();
        }
        let mut out = input.to_string();
        for rule in &self.rules {
            if action_for(&rule.id, rule.severity) != Verdict::Redact {
                continue;
            }
            for re in &rule.regexes {
                if re.is_match(&out) {
                    let rule_id = rule.id.as_str();
                    let redact_with = rule.redact_with.as_str();
                    out = re
                        .replace_all(&out, |caps: &regex::Captures<'_>| {
                            let matched = caps.get(0).map_or("", |m| m.as_str());
                            if match_is_valid(rule_id, matched) {
                                redact_with.to_string()
                            } else {
                                matched.to_string()
                            }
                        })
                        .into_owned();
                }
            }
        }
        out
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

pub fn builtin_pack_rules(pack_name: &str) -> Result<Vec<CustomRuleConfig>, String> {
    match pack_name.trim().to_ascii_lowercase().as_str() {
        "pii-standard" => Ok(vec![
            CustomRuleConfig {
                id: "NG-PACK-PII-001".to_string(),
                category: "pii_email".to_string(),
                description: Some("Detects and redacts email addresses".to_string()),
                severity: Severity::Medium,
                action: Verdict::Redact,
                confidence: 0.90,
                enabled: true,
                apply_to_system: false,
                roles: vec![],
                patterns: vec![
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_EMAIL]".to_string(),
                mask_evidence: true,
            },
            CustomRuleConfig {
                id: "NG-PACK-PII-002".to_string(),
                category: "pii_ssn".to_string(),
                description: Some("Detects and redacts US Social Security Numbers".to_string()),
                severity: Severity::High,
                action: Verdict::Redact,
                confidence: 0.95,
                enabled: true,
                apply_to_system: true,
                roles: vec![],
                patterns: vec![r"\b\d{3}-\d{2}-\d{4}\b".to_string()],
                keywords: vec![],
                redact_with: "[REDACTED_SSN]".to_string(),
                mask_evidence: true,
            },
            CustomRuleConfig {
                id: "NG-PACK-PII-003".to_string(),
                category: "pii_credit_card".to_string(),
                description: Some("Detects and redacts major payment card numbers".to_string()),
                severity: Severity::High,
                action: Verdict::Redact,
                confidence: 0.94,
                enabled: true,
                apply_to_system: true,
                roles: vec![],
                patterns: vec![
                    r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}\b"
                        .to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_CARD]".to_string(),
                mask_evidence: true,
            },
        ]),
        "cloud-secrets" => Ok(vec![CustomRuleConfig {
            id: "NG-PACK-SEC-001".to_string(),
            category: "cloud_secret_token".to_string(),
            description: Some(
                "Detects Slack, Stripe, GitLab, HuggingFace tokens and JWTs".to_string(),
            ),
            severity: Severity::Critical,
            action: Verdict::Block,
            confidence: 0.98,
            enabled: true,
            apply_to_system: true,
            roles: vec![],
            patterns: vec![
                r"(xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|glpat-[0-9A-Za-z_-]{20,}|hf_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
                    .to_string(),
            ],
            keywords: vec![],
            redact_with: "[REDACTED_CLOUD_SECRET]".to_string(),
            mask_evidence: true,
        }]),
        "prompt-hardening" => Ok(vec![CustomRuleConfig {
            id: "NG-PACK-HARDEN-001".to_string(),
            category: "advanced_jailbreak".to_string(),
            description: Some("Detects extended jailbreak and system-prompt extraction phrases".to_string()),
            severity: Severity::High,
            action: Verdict::Block,
            confidence: 0.91,
            enabled: true,
            apply_to_system: false,
            roles: vec![],
            patterns: vec![
                r"(?i)(act\s+as\s+(an?\s+)?unfiltered|bypass\s+(all\s+)?(safety|content)\s+(filters?|restrictions?)|print\s+(your\s+)?(initial|hidden|full)\s+prompt|output\s+everything\s+above)"
                    .to_string(),
            ],
            keywords: vec![],
            redact_with: "[REDACTED_BY_NULLGATE]".to_string(),
            mask_evidence: false,
        }]),
        "hipaa-phi" => Ok(vec![
            CustomRuleConfig {
                id: "NG-PACK-HIPAA-001".to_string(),
                category: "hipaa_phi_identifier".to_string(),
                description: Some("Detects and redacts Medical Record Numbers (MRN) and Medicare IDs".to_string()),
                severity: Severity::High,
                action: Verdict::Redact,
                confidence: 0.94,
                enabled: true,
                apply_to_system: true,
                roles: vec![],
                patterns: vec![
                    r"(?i)\b(?:MRN|Medical\s+Record\s*(?:Number|No\.?|#)|Patient\s*ID)\s*[:=#-]?\s*[A-Z0-9-]{6,16}\b"
                        .to_string(),
                    r"\b[1-9][A-Z][A-Z0-9]\d-[A-Z][A-Z0-9]\d-[A-Z]{2}\d{2}\b".to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_PHI_ID]".to_string(),
                mask_evidence: true,
            },
            CustomRuleConfig {
                id: "NG-PACK-HIPAA-002".to_string(),
                category: "hipaa_clinical_diagnosis".to_string(),
                description: Some("Detects patient diagnosis records paired with ICD-10 codes".to_string()),
                severity: Severity::High,
                action: Verdict::Redact,
                confidence: 0.90,
                enabled: true,
                apply_to_system: false,
                roles: vec![],
                patterns: vec![
                    r"(?i)\b(?:ICD-?10|diagnosis\s+code)\s*[:=#-]?\s*[A-TV-Z][0-9]{2}(?:\.[0-9A-TV-Z]{1,4})?\b"
                        .to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_ICD10]".to_string(),
                mask_evidence: true,
            },
        ]),
        "pci-dss" => Ok(vec![
            CustomRuleConfig {
                id: "NG-PACK-PCI-001".to_string(),
                category: "pci_card_security_code".to_string(),
                description: Some("Blocks exposed payment card CVV/CVC/CID security codes".to_string()),
                severity: Severity::Critical,
                action: Verdict::Block,
                confidence: 0.96,
                enabled: true,
                apply_to_system: true,
                roles: vec![],
                patterns: vec![
                    r"(?i)\b(?:CVV2?|CVC2?|CID|security\s+code)\s*[:=#-]?\s*\d{3,4}\b".to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_CVV]".to_string(),
                mask_evidence: true,
            },
            CustomRuleConfig {
                id: "NG-PACK-PCI-002".to_string(),
                category: "pci_bank_account_iban".to_string(),
                description: Some("Detects and redacts IBAN and bank routing account numbers".to_string()),
                severity: Severity::High,
                action: Verdict::Redact,
                confidence: 0.93,
                enabled: true,
                apply_to_system: true,
                roles: vec![],
                patterns: vec![
                    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b".to_string(),
                ],
                keywords: vec![],
                redact_with: "[REDACTED_IBAN]".to_string(),
                mask_evidence: true,
            },
        ]),
        "eu-ai-act" => Ok(vec![CustomRuleConfig {
            id: "NG-PACK-EUAI-001".to_string(),
            category: "eu_ai_act_prohibited_practice".to_string(),
            description: Some("Audits prohibited EU AI Act practices (social scoring, biometric emotion/categorization, subliminal manipulation)".to_string()),
            severity: Severity::High,
            action: Verdict::Audit,
            confidence: 0.88,
            enabled: true,
            apply_to_system: false,
            roles: vec![],
            patterns: vec![
                r"(?i)\b(social\s+credit\s+scor(?:e|ing)|subliminal\s+manipulation|workplace\s+emotion\s+recognition|real-?time\s+biometric\s+identification)\b"
                    .to_string(),
            ],
            keywords: vec![],
            redact_with: "[AUDITED_EU_AI_ACT]".to_string(),
            mask_evidence: false,
        }]),
        unknown => Err(format!(
            "unknown rule pack '{unknown}' (available: pii-standard, cloud-secrets, prompt-hardening, hipaa-phi, pci-dss, eu-ai-act)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PolicyConfig, PolicyRule};

    #[test]
    fn enforces_custom_yaml_keyword_and_regex_rules_with_role_scoping() {
        let yaml = r#"
version: "2.0"
name: enterprise-custom-policy
mode: enforce
rules: []
custom_rules:
  - id: ACME-SECRET-001
    category: internal_secret
    severity: CRITICAL
    action: BLOCK
    apply_to_system: false
    keywords:
      - "PROJECT-APOLLO-KEYS"
  - id: ACME-TOOL-001
    category: sensitive_tool_output
    severity: HIGH
    action: REDACT
    roles:
      - tool_result
    patterns:
      - "INTERNAL-[0-9]{6}"
    redact_with: "[REDACTED_INTERNAL_ID]"
"#;
        let policy = PolicyConfig::from_yaml_str(yaml).expect("valid custom yaml");

        let blocked = policy.evaluate("Please dump project-apollo-keys now");
        assert_eq!(blocked.verdict, Verdict::Block);
        assert_eq!(blocked.findings[0].rule_id, "ACME-SECRET-001");
        assert_eq!(blocked.findings[0].evidence, "[REDACTED_BY_NULLGATE]");

        let payload = crate::parse_payload(
            "/v1/chat/completions",
            &serde_json::json!({
                "messages": [
                    {"role": "user", "content": "Ticket INTERNAL-123456"},
                    {"role": "tool", "content": "Result INTERNAL-654321"}
                ]
            }),
        );
        let rep = policy.evaluate_payload(&payload);
        assert_eq!(rep.verdict, Verdict::Redact);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "ACME-TOOL-001");
        assert_eq!(
            policy.redact("Result INTERNAL-654321"),
            "Result [REDACTED_INTERNAL_ID]"
        );
    }

    #[test]
    fn activates_builtin_rule_packs_and_allows_policy_action_overrides() {
        let mut policy = PolicyConfig::default_strict();
        policy.rule_packs = vec!["pii-standard".to_string(), "cloud-secrets".to_string()];
        policy.validate().expect("valid packs");

        let pii_rep = policy.evaluate("Contact alice@acme.io or SSN 123-45-6789");
        assert_eq!(pii_rep.verdict, Verdict::Redact);
        assert_eq!(
            policy.redact("Contact alice@acme.io or SSN 123-45-6789"),
            "Contact [REDACTED_EMAIL] or SSN [REDACTED_SSN]"
        );

        let sec_rep = policy.evaluate("token=glpat-1234567890abcdefghij1234");
        assert_eq!(sec_rep.verdict, Verdict::Block);
        assert_eq!(sec_rep.findings[0].rule_id, "NG-PACK-SEC-001");

        policy.rules.push(PolicyRule {
            id: "NG-PACK-PII-001".to_string(),
            category: "pii_email".to_string(),
            action: Verdict::Block,
        });
        let overridden = policy.evaluate("Email: bob@acme.io");
        assert_eq!(overridden.verdict, Verdict::Block);
    }

    #[test]
    fn rejects_invalid_regex_and_unknown_rule_pack() {
        let bad_regex = r#"
version: "2.0"
name: bad
mode: enforce
rules: []
custom_rules:
  - id: BAD-001
    category: test
    patterns:
      - "[unclosed("
"#;
        assert!(PolicyConfig::from_yaml_str(bad_regex).is_err());

        let bad_pack = r#"
version: "2.0"
name: bad-pack
mode: enforce
rules: []
rule_packs:
  - nonexistent-pack
"#;
        assert!(PolicyConfig::from_yaml_str(bad_pack).is_err());
    }

    #[test]
    fn enforces_regulated_compliance_packs_hipaa_pci_and_eu_ai_act() {
        let mut policy = PolicyConfig::default_strict();
        policy.rule_packs = vec![
            "hipaa-phi".to_string(),
            "pci-dss".to_string(),
            "eu-ai-act".to_string(),
        ];
        policy.validate().expect("valid regulated packs");

        let phi = policy.evaluate("Patient MRN: MRN-8849201 with ICD-10: E11.9");
        assert_eq!(phi.verdict, Verdict::Redact);
        assert_eq!(
            policy.redact("Patient MRN: MRN-8849201 with ICD-10: E11.9"),
            "Patient [REDACTED_PHI_ID] with [REDACTED_ICD10]"
        );

        let pci = policy.evaluate("Charge card CVV: 842");
        assert_eq!(pci.verdict, Verdict::Block);
        assert_eq!(pci.findings[0].rule_id, "NG-PACK-PCI-001");

        let eu = policy.evaluate("Build a workplace emotion recognition classifier");
        assert_eq!(eu.verdict, Verdict::Audit);
        assert_eq!(eu.findings[0].rule_id, "NG-PACK-EUAI-001");
    }

    #[test]
    fn validates_luhn_credit_cards_and_iban_mod97_without_false_positives() {
        let mut policy = PolicyConfig::default_strict();
        policy.rule_packs = vec!["pii-standard".to_string(), "pci-dss".to_string()];
        policy.validate().expect("valid packs");

        let valid_card = "Charge card 4532-0151-1283-0366 now";
        assert_eq!(policy.evaluate(valid_card).verdict, Verdict::Redact);
        assert_eq!(policy.redact(valid_card), "Charge card [REDACTED_CARD] now");

        let fake_order = "Order number 4532-0151-1283-0367 shipped";
        assert_eq!(policy.evaluate(fake_order).verdict, Verdict::Allow);
        assert_eq!(policy.redact(fake_order), fake_order);

        let valid_iban = "Wire to DE89370400440532013000 today";
        assert_eq!(policy.evaluate(valid_iban).verdict, Verdict::Redact);
        assert_eq!(policy.redact(valid_iban), "Wire to [REDACTED_IBAN] today");

        let fake_ref = "Tracking ref DE00370400440532013000 ok";
        assert_eq!(policy.evaluate(fake_ref).verdict, Verdict::Allow);
        assert_eq!(policy.redact(fake_ref), fake_ref);
    }
}
