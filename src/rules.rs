use crate::model::{RuleCategory, Severity};
use crate::validators::ValidatorKind;
use anyhow::{Context, Result};
use regex::{Regex, RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::path::Path;

/// How a rule's regex is applied to a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScanMode {
    /// Matched against each line in isolation (the default; no match can span `\n`).
    #[default]
    PerLine,
    /// Matched against the whole buffer with every run of ASCII whitespace
    /// (newlines included) collapsed to a single space, so a match may span lines.
    WholeBuffer,
}

#[derive(Debug, Clone)]
pub struct RuleSpec {
    pub id: String,
    pub category: RuleCategory,
    pub description: String,
    pub severity: Severity,
    pub pattern: String,
    /// Which capture group holds the actual match (0 = full match, 1+ = capture group).
    pub secret_group: usize,
    /// Optional minimum Shannon entropy required for the extracted match.
    pub min_entropy: Option<f64>,
    /// Whether this rule is a generic/heuristic rule (can be disabled via --no-entropy).
    pub is_generic: bool,
    /// Optional minimum distinct character classes (lower/upper/digit/symbol).
    pub min_char_classes: Option<u8>,
    /// Optional algorithmic validator (Luhn, SSN, IBAN, ABA routing, email, phone).
    pub validator: Option<ValidatorKind>,
    /// Per-line (default) or whole-buffer matching.
    pub scan_mode: ScanMode,
    /// Signature (flag-the-file) rule: whole-buffer preview is the matched span only,
    /// never surrounding raw context (which could contain real credentials).
    pub preview_match_only: bool,
}

pub struct CompiledRule {
    pub spec: RuleSpec,
    pub regex: Regex,
}

pub struct RuleEngine {
    pub regex_set: RegexSet,
    pub rules: Vec<CompiledRule>,
    /// True when at least one rule uses `ScanMode::WholeBuffer`.
    pub has_whole_buffer: bool,
    /// Dedicated `RegexSet` over only the `ScanMode::WholeBuffer` rules (empty when none),
    /// so the whole-buffer pass never re-runs the PerLine rules.
    pub whole_buffer_regex_set: RegexSet,
    /// `rules` indices of the WholeBuffer rules; set index `i` maps to `whole_buffer_indices[i]`.
    pub whole_buffer_indices: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleBuildOptions {
    pub include_secrets: bool,
    pub include_pii: bool,
    pub include_generic: bool,
}

impl Default for RuleBuildOptions {
    fn default() -> Self {
        Self {
            include_secrets: true,
            include_pii: false,
            include_generic: true,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct CustomConfig {
    #[serde(default)]
    pub rules: Vec<CustomRuleToml>,
    #[serde(default)]
    pub allowlist: CustomAllowlistToml,
    /// Secret key for HMAC fingerprints of PII / financial findings
    /// (overridden by the `KEYHOUND_FINGERPRINT_KEY` environment variable).
    pub fingerprint_key: Option<String>,
}

fn default_category() -> RuleCategory {
    RuleCategory::Secret
}

#[derive(Debug, Deserialize)]
pub struct CustomRuleToml {
    pub id: String,
    #[serde(default = "default_category")]
    pub category: RuleCategory,
    pub description: String,
    pub severity: Severity,
    pub pattern: String,
    #[serde(default)]
    pub secret_group: usize,
    pub min_entropy: Option<f64>,
    #[serde(default)]
    pub is_generic: bool,
    pub min_char_classes: Option<u8>,
    pub validator: Option<ValidatorKind>,
    #[serde(default)]
    pub scan_mode: ScanMode,
    /// Signature (flag-the-file) rule: whole-buffer preview is the matched span only,
    /// never surrounding raw context (which could contain real credentials).
    #[serde(default)]
    pub preview_match_only: bool,
}

#[derive(Debug, Deserialize, Default)]
pub struct CustomAllowlistToml {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
}

impl RuleEngine {
    pub fn build(include_generic: bool, extra_rules: Vec<RuleSpec>) -> Result<Self> {
        Self::build_with_options(
            RuleBuildOptions {
                include_secrets: true,
                include_pii: false,
                include_generic,
            },
            extra_rules,
        )
    }

    pub fn build_with_options(opts: RuleBuildOptions, extra_rules: Vec<RuleSpec>) -> Result<Self> {
        let mut specs = Vec::new();
        if opts.include_secrets {
            specs.extend(builtin_secret_rules());
        }
        if opts.include_pii {
            specs.extend(builtin_pii_and_financial_rules());
        }
        specs.extend(extra_rules);

        if !opts.include_generic {
            specs.retain(|r| !r.is_generic);
        }

        let mut ids = std::collections::HashSet::new();
        for spec in &specs {
            if !ids.insert(spec.id.as_str()) {
                anyhow::bail!("duplicate rule id '{}'", spec.id);
            }
        }

        let compiled_patterns: Vec<String> =
            specs.iter().map(|r| ascii_word_boundaries(&r.pattern)).collect();
        // Measured compiled size of the full builtin set is ~10.3 MiB (just over the 10 MiB
        // default; bisected 10260 KiB fails, 10400 KiB passes), so cap at 32 MiB (>= 2x, pow2).
        // Per-rule `Regex::new` below intentionally keeps the default 10 MiB cap so a single
        // oversized rule fails loudly by name.
        let regex_set = RegexSetBuilder::new(&compiled_patterns)
            .size_limit(32 * 1024 * 1024)
            .build()
            .context("failed to compile RegexSet")?;

        let compiled_patterns_ref = compiled_patterns.clone();
        let mut rules = Vec::with_capacity(specs.len());
        for (spec, pattern) in specs.into_iter().zip(compiled_patterns) {
            let regex = Regex::new(&pattern)
                .with_context(|| format!("invalid regex in rule '{}'", spec.id))?;
            rules.push(CompiledRule { spec, regex });
        }

        let whole_buffer_indices: Vec<usize> = rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.spec.scan_mode == ScanMode::WholeBuffer)
            .map(|(i, _)| i)
            .collect();
        let wb_patterns: Vec<&str> = whole_buffer_indices
            .iter()
            .map(|&i| compiled_patterns_ref[i].as_str())
            .collect();
        // Same 32 MiB cap and rationale as the full set above.
        let whole_buffer_regex_set = RegexSetBuilder::new(&wb_patterns)
            .size_limit(32 * 1024 * 1024)
            .build()
            .context("failed to compile whole-buffer RegexSet")?;
        let has_whole_buffer = !whole_buffer_indices.is_empty();
        Ok(Self {
            regex_set,
            rules,
            has_whole_buffer,
            whole_buffer_regex_set,
            whole_buffer_indices,
        })
    }
}

/// Rewrites `\b` to the ASCII-only `(?-u:\b)`.
///
/// Unicode word boundaries cannot be evaluated by the regex crate's lazy DFA once
/// the haystack contains non-ASCII text, which forces a fallback to the far
/// slower PikeVM. Every token shape we detect is ASCII, so ASCII boundaries give
/// identical results on the matches we care about.
fn ascii_word_boundaries(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('b') => out.push_str("(?-u:\\b)"),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn load_custom_config(path: &Path) -> Result<CustomConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    let cfg: CustomConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
    Ok(cfg)
}

impl From<CustomRuleToml> for RuleSpec {
    fn from(r: CustomRuleToml) -> Self {
        Self {
            id: r.id,
            category: r.category,
            description: r.description,
            severity: r.severity,
            pattern: r.pattern,
            secret_group: r.secret_group,
            min_entropy: r.min_entropy,
            is_generic: r.is_generic,
            min_char_classes: r.min_char_classes,
            validator: r.validator,
            scan_mode: r.scan_mode,
            preview_match_only: r.preview_match_only,
        }
    }
}

fn secret_rule(
    id: &str,
    description: &str,
    severity: Severity,
    pattern: &str,
    min_entropy: Option<f64>,
    min_char_classes: Option<u8>,
) -> RuleSpec {
    RuleSpec {
        id: id.into(),
        category: RuleCategory::Secret,
        description: description.into(),
        severity,
        pattern: pattern.into(),
        secret_group: 1,
        min_entropy,
        is_generic: false,
        min_char_classes,
        validator: None,
        scan_mode: ScanMode::PerLine,
        preview_match_only: false,
    }
}

/// Like [`secret_rule`] but matched against the whole (whitespace-normalized) buffer.
pub fn secret_rule_wb(
    id: &str,
    description: &str,
    severity: Severity,
    pattern: &str,
    min_entropy: Option<f64>,
    min_char_classes: Option<u8>,
) -> RuleSpec {
    RuleSpec {
        scan_mode: ScanMode::WholeBuffer,
        ..secret_rule(
            id,
            description,
            severity,
            pattern,
            min_entropy,
            min_char_classes,
        )
    }
}

/// Regex for a MetaMask vault: `data` then `iv`/`salt` (either order) base64 string fields, with a
/// bounded gap between them (modern vaults insert `"keyMetadata":{...}`). Only the opening
/// `{` is captured, so the finding never carries vault bytes.
fn metamask_vault_pattern() -> String {
    let field = |k: &str, min: u32| {
        format!(r#"\\?"{k}\\?"\s*:\s*\\?"[A-Za-z0-9+/=]{{{min},}}\\?""#)
    };
    let (d, i, s) = (field("data", 24), field("iv", 16), field("salt", 16));
    let sep = r".{0,300}?";
    // "data" leads in real vaults; iv/salt may follow in either order (kept small: the
    // regex-set size limit is easy to hit with bounded gaps).
    let perms = [[&d, &i, &s], [&d, &s, &i]];
    let alts: Vec<String> = perms
        .iter()
        .map(|p| p.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(sep))
        .collect();
    format!(r"(?s)(\{{)\s*(?:{})", alts.join("|"))
}

pub fn builtin_secret_rules() -> Vec<RuleSpec> {
    let mut rules = vec![
        // --- Cloud Providers ---
        secret_rule(
            "aws-access-key-id",
            "AWS Access Key ID",
            Severity::High,
            r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "aws-secret-access-key",
            "AWS Secret Access Key",
            Severity::Critical,
            r#"(?i)aws[_\-. ]?secret[_\-. ]?(?:access[_\-. ]?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"#,
            Some(4.2),
            Some(3),
        ),
        secret_rule(
            "gcp-api-key",
            "Google Cloud / Firebase API Key",
            Severity::High,
            r"\b(AIza[0-9A-Za-z\-_]{35})(?:[^A-Za-z0-9_\-]|$)",
            Some(3.8),
            Some(3),
        ),
        secret_rule(
            "gcp-oauth-access-token",
            "Google OAuth2 Access Token",
            Severity::High,
            r"\b(ya29\.[0-9A-Za-z\-_]{30,})(?:[^A-Za-z0-9_\-]|$)",
            Some(3.8),
            Some(3),
        ),
        secret_rule(
            "azure-storage-connection-string",
            "Azure Storage Account Key",
            Severity::Critical,
            r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)",
            Some(4.5),
            Some(3),
        ),
        // --- Code Hosting & Package Registries ---
        secret_rule(
            "github-pat",
            "GitHub Personal / OAuth / App Token",
            Severity::Critical,
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "github-fine-grained-pat",
            "GitHub Fine-Grained Personal Access Token",
            Severity::Critical,
            r"\b(github_pat_[A-Za-z0-9_]{82})\b",
            Some(3.8),
            Some(2),
        ),
        secret_rule(
            "gitlab-pat",
            "GitLab Personal Access Token",
            Severity::Critical,
            r"\b(glpat-[A-Za-z0-9\-_]{20,})(?:[^A-Za-z0-9_\-]|$)",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "npm-access-token",
            "npm Access Token",
            Severity::Critical,
            r"\b(npm_[A-Za-z0-9]{36})\b",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "pypi-api-token",
            "PyPI Upload API Token",
            Severity::Critical,
            r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.0),
            Some(3),
        ),
        secret_rule(
            "docker-pat",
            "Docker Hub Personal Access Token",
            Severity::High,
            r"\b(dckr_pat_[A-Za-z0-9\-_]{27})(?:[^A-Za-z0-9_\-]|$)",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "huggingface-token",
            "Hugging Face API Token",
            Severity::High,
            r"\b(hf_[A-Za-z]{34})\b",
            Some(3.5),
            Some(2),
        ),
        // --- AI & SaaS ---
        secret_rule(
            "openai-api-key",
            "OpenAI API Key",
            Severity::Critical,
            r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.0),
            Some(3),
        ),
        secret_rule(
            "anthropic-api-key",
            "Anthropic API Key",
            Severity::Critical,
            r"\b(sk-ant-api03-[A-Za-z0-9\-_]{80,})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.2),
            Some(3),
        ),
        secret_rule(
            "anthropic-admin-key",
            "Anthropic Admin API Key",
            Severity::Critical,
            r"\b(sk-ant-admin01-[A-Za-z0-9\-_]{80,})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.2),
            Some(3),
        ),
        secret_rule(
            "stripe-live-key",
            "Stripe Live / Restricted API Key",
            Severity::Critical,
            r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "slack-token",
            "Slack Bot / User / App Token",
            Severity::High,
            r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}|xox[pe]-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32})\b",
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "slack-webhook",
            "Slack Incoming Webhook URL",
            Severity::Medium,
            r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24})",
            None,
            None,
        ),
        secret_rule(
            "discord-webhook",
            "Discord Webhook URL",
            Severity::Medium,
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,})",
            None,
            None,
        ),
        secret_rule(
            "sendgrid-api-key",
            "SendGrid API Key",
            Severity::High,
            r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.2),
            Some(3),
        ),
        secret_rule(
            "twilio-api-key",
            "Twilio API Key",
            Severity::High,
            r#"(?i)twilio[^=\n]{0,30}[:=]\s*["']?(SK[0-9a-fA-F]{32})["']?"#,
            Some(3.3),
            Some(2),
        ),
        secret_rule(
            "shopify-access-token",
            "Shopify Access / Private App Token",
            Severity::High,
            r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b",
            Some(3.3),
            Some(2),
        ),
        secret_rule(
            "telegram-bot-token",
            "Telegram Bot API Token",
            Severity::High,
            r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})(?:[^A-Za-z0-9_\-]|$)",
            Some(3.8),
            Some(3),
        ),
        // --- Crypto wallets ---
        // Structural prefilter: a run of 12+ lowercase words. The scanner then slides
        // 24..12-word windows over the run (wordlist + checksum) to find the real mnemonic.
        RuleSpec {
            // Labeled `financial` (crypto value) but kept in the default rule set so a
            // plain `keyhound scan` still finds it; see builtin_secret_rules placement.
            category: RuleCategory::Financial,
            validator: Some(ValidatorKind::Bip39Mnemonic),
            ..secret_rule_wb(
                "crypto-seed-phrase",
                "BIP-39 Crypto Wallet Seed Phrase",
                Severity::Critical,
                r"\b([a-z]{3,8}(?: [a-z]{3,8}){11,})\b",
                None,
                None,
            )
        },
        // --- Plaintext password-manager exports (flag the file, one finding per file) ---
        RuleSpec {
            preview_match_only: true,
            ..secret_rule_wb(
            "password-export-csv",
            "Plaintext Password Export (browser/manager CSV with credential columns)",
            Severity::Critical,
            r"(?i)\b(name,url,username,password(?:,[A-Za-z_]+)*)\b",
            None,
            None,
        )
        },
        RuleSpec {
            preview_match_only: true,
            ..secret_rule_wb(
            "password-export-json",
            "Plaintext Password Export (password-manager JSON with login credentials)",
            Severity::Critical,
            r#"(?s)("items"\s*:\s*\[)(?:.{0,4000}?"login"\s*:\s*\{.{0,1500}?"password"\s*:)"#,
            None,
            None,
        )
        },
        // --- Wallet files (flag the file; preview limited to the signature) ---
        // Web3 Secret Storage v3: a "crypto" object holding a hex "ciphertext" and a "kdf",
        // in either order, within a bounded distance.
        RuleSpec {
            category: RuleCategory::Financial,
            preview_match_only: true,
            ..secret_rule_wb(
                "eth-keystore-json",
                "Ethereum Keystore (Web3 Secret Storage v3 JSON)",
                Severity::High,
                r#"(?s)("[Cc]rypto"\s*:\s*\{)(?:.{0,600}?"ciphertext"\s*:\s*"[0-9a-fA-F]{16,}".{0,600}?"kdf"\s*:\s*"(?:scrypt|pbkdf2)"|.{0,600}?"kdf"\s*:\s*"(?:scrypt|pbkdf2)".{0,600}?"ciphertext"\s*:\s*"[0-9a-fA-F]{16,}")"#,
                None,
                None,
            )
        },
        // MetaMask vault: {"data":"<b64>","iv":"<b64>","salt":"<b64>"} (any key order; the
        // quotes may be backslash-escaped when the vault is stored as a JSON string).
        RuleSpec {
            category: RuleCategory::Financial,
            preview_match_only: true,
            ..secret_rule_wb(
                "metamask-vault",
                "MetaMask Encrypted Vault",
                Severity::High,
                &metamask_vault_pattern(),
                None,
                None,
            )
        },
        // --- TOTP / 2FA ---
        RuleSpec {
            validator: Some(ValidatorKind::Base32Secret),
            ..secret_rule(
                "otpauth-totp-uri",
                "otpauth:// TOTP/HOTP Secret",
                Severity::High,
                r#"\botpauth://[^\s"'<>]*?[?&]secret=([A-Za-z0-9=]+)"#,
                None,
                None,
            )
        },
        // --- Cryptographic Keys, Auth & Databases ---
        secret_rule(
            "private-key-pem",
            "Private Key PEM Header",
            Severity::Critical,
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)",
            None,
            None,
        ),
        secret_rule(
            "putty-private-key",
            "PuTTY Private Key File",
            Severity::High,
            r"(PuTTY-User-Key-File-[23]:)",
            None,
            None,
        ),
        secret_rule(
            "database-connection-uri",
            "Database Connection String with Embedded Credentials",
            Severity::High,
            r#"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@]+:[^/\s@]{6,}@[^\s'"`]+)"#,
            Some(3.2),
            Some(2),
        ),
        // --- Credential dotfiles ---
        // Whole-buffer so the common multi-line layout (machine/login/password on separate lines) matches.
        secret_rule_wb(
            "netrc-password",
            ".netrc Machine Password",
            Severity::High,
            r"(?i)\bmachine\s+\S+\s+login\s+\S+\s+password\s+(\S{6,})",
            Some(2.5),
            Some(2),
        ),
        secret_rule(
            "git-credentials-url",
            "Git Credentials URL with Embedded Token/Password",
            Severity::High,
            r#"\bhttps?://[^/\s:@'"]+:([^/\s@'"]{6,})@[A-Za-z0-9][A-Za-z0-9.\-]*"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "npmrc-authtoken",
            ".npmrc Registry Auth Token",
            Severity::High,
            r"//[^\s/]+/\S*:_authToken=([A-Za-z0-9_\-.=+/]{10,})",
            Some(3.0),
            Some(2),
        ),
        // Limits: 800-char gap, `type` must precede `private_key`, PKCS#8 header only (no RSA header).
        // Service-account key: "type": "service_account" followed (bounded) by a PEM
        // "private_key". Only the type signature is captured so key bytes never leak.
        RuleSpec {
            preview_match_only: true,
            ..secret_rule_wb(
                "gcp-service-account-json",
                "Google Cloud Service Account Key (JSON)",
                Severity::Critical,
                r#"(?s)("type"\s*:\s*"service_account")(?:.{0,800}?"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----)"#,
                None,
                None,
            )
        },
        // --- Additional API providers (simple bounded prefix patterns) ---
        secret_rule(
            "sentry-dsn",
            "Sentry DSN",
            Severity::High,
            r#"\bhttps://([0-9a-f]{32})@(?:o[0-9]+\.)?[a-z0-9.\-]*ingest(?:\.[a-z]{2})?\.sentry\.io/[0-9]+"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "linear-api-key",
            "Linear API Key",
            Severity::High,
            r#"\b(lin_api_[A-Za-z0-9]{40})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "notion-token",
            "Notion Integration Token",
            Severity::High,
            r#"\b((?:ntn_[A-Za-z0-9]{40,50}|secret_[A-Za-z0-9]{43}))\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "vercel-blob-token",
            "Vercel Blob Read/Write Token",
            Severity::High,
            r#"\b(vercel_blob_rw_[A-Za-z0-9]{12,}_[A-Za-z0-9]{20,})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "netlify-pat",
            "Netlify Personal Access Token",
            Severity::High,
            r#"\b(nfp_[A-Za-z0-9]{36})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "cloudflare-origin-ca-key",
            "Cloudflare Origin CA Key",
            Severity::High,
            r#"\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "cloudflare-api-token",
            "Cloudflare API Token",
            Severity::High,
            r#"(?i)\bcloudflare[_\-]?(?:api[_\-]?)?(?:token|key)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{37,40})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "datadog-api-key",
            "Datadog API Key",
            Severity::High,
            r#"(?i)\b(?:dd|datadog)[_\-]?api[_\-]?key["']?\s*[:=]\s*["']?([a-f0-9]{32})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "datadog-app-key",
            "Datadog Application Key",
            Severity::High,
            r#"(?i)\b(?:dd|datadog)[_\-]?app(?:lication)?[_\-]?key["']?\s*[:=]\s*["']?([a-f0-9]{40})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "newrelic-user-key",
            "New Relic User API Key",
            Severity::High,
            r#"\b(NRAK-[A-Z0-9]{27})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "supabase-access-token",
            "Supabase Access Token",
            Severity::High,
            r#"\b(sbp_[a-f0-9]{40})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "planetscale-token",
            "PlanetScale Token",
            Severity::High,
            r#"\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-.]{32,64})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "flyio-access-token",
            "Fly.io Access Token",
            Severity::High,
            r#"\b(fo1_[A-Za-z0-9_\-]{43})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "digitalocean-token",
            "DigitalOcean Token",
            Severity::Critical,
            r#"\b((?:dop|doo|dor)_v1_[a-f0-9]{64})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "heroku-api-key",
            "Heroku Platform API Key",
            Severity::High,
            r#"\b(HRKU-AA[A-Za-z0-9_\-]{58})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "mailchimp-api-key",
            "Mailchimp API Key",
            Severity::High,
            r#"\b([a-f0-9]{32}-us[0-9]{1,2})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "square-access-token",
            "Square Access Token",
            Severity::Critical,
            r#"\b((?:sq0atp-[A-Za-z0-9_\-]{22}|EAAA[A-Za-z0-9_\-]{60}))\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "square-oauth-secret",
            "Square OAuth Secret",
            Severity::Critical,
            r#"\b(sq0csp-[A-Za-z0-9_\-]{43})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "groq-api-key",
            "Groq API Key",
            Severity::High,
            r#"\b(gsk_[A-Za-z0-9]{52})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "xai-api-key",
            "xAI API Key",
            Severity::High,
            r#"\b(xai-[A-Za-z0-9]{80})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "replicate-api-token",
            "Replicate API Token",
            Severity::High,
            r#"\b(r8_[A-Za-z0-9]{37})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "perplexity-api-key",
            "Perplexity API Key",
            Severity::High,
            r#"\b(pplx-[A-Za-z0-9]{48})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "postman-api-key",
            "Postman API Key",
            Severity::High,
            r#"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "figma-pat",
            "Figma Personal Access Token",
            Severity::High,
            r#"\b(figd_[A-Za-z0-9_\-]{40})\b"#,
            Some(3.5),
            Some(2),
        ),
        secret_rule(
            "airtable-pat",
            "Airtable Personal Access Token",
            Severity::High,
            r#"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "terraform-cloud-token",
            "Terraform Cloud API Token",
            Severity::Critical,
            r#"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{60,70})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "onepassword-service-account",
            "1Password Service Account Token",
            Severity::Critical,
            r#"\b(ops_eyJ[A-Za-z0-9+/=_\-]{250,})"#,
            Some(4.0),
            Some(3),
        ),
        secret_rule(
            "doppler-token",
            "Doppler Token",
            Severity::High,
            r#"\b(dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44})\b"#,
            Some(3.5),
            Some(3),
        ),
        secret_rule(
            "databricks-token",
            "Databricks Personal Access Token",
            Severity::High,
            r#"\b(dapi[a-f0-9]{32})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "pulumi-access-token",
            "Pulumi Access Token",
            Severity::High,
            r#"\b(pul-[a-f0-9]{40})\b"#,
            Some(3.0),
            Some(2),
        ),
        secret_rule(
            "jwt-token",
            "JSON Web Token (JWT)",
            Severity::Medium,
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{16,})(?:[^A-Za-z0-9_\-]|$)",
            Some(4.2),
            Some(3),
        ),
        secret_rule(
            "bearer-token-header",
            "Hardcoded Authorization Bearer Token",
            Severity::Medium,
            r#"(?i)authorization["']?\s*[:=]\s*["']?Bearer\s+([A-Za-z0-9\-._~+/]{24,}=*)["']?"#,
            Some(4.0),
            Some(3),
        ),
    ];

    // Generic High-Entropy Secret Assignment
    rules.push(RuleSpec {
        id: "generic-high-entropy-secret".into(),
        category: RuleCategory::Secret,
        description: "High-Entropy Secret / Credential Assignment".into(),
        severity: Severity::Low,
        pattern: r#"(?i)\b(?:api[_\-.]?key|secret[_\-.]?key|access[_\-.]?token|auth[_\-.]?token|client[_\-.]?secret|private[_\-.]?key|db[_\-.]?pass(?:word)?|password|passwd|bearer[_\-.]?token|signing[_\-.]?secret)\b["']?\s*[:=]\s*["']([A-Za-z0-9+/=_\-!@#$%^&*]{16,120})["']"#.into(),
        secret_group: 1,
        min_entropy: Some(4.1),
        is_generic: true,
        min_char_classes: Some(3),
        validator: None,
        scan_mode: ScanMode::PerLine,
        preview_match_only: false,
    });

    rules
}

/// PII and Financial/Payment Card rules (enabled via `--pii` or `--only-pii`).
pub fn builtin_pii_and_financial_rules() -> Vec<RuleSpec> {
    vec![
        // --- Financial / PCI-DSS ---
        RuleSpec {
            id: "credit-card-number".into(),
            category: RuleCategory::Financial,
            description: "Payment Card Number (Luhn-validated Visa/MC/Amex/Discover/JCB/Diners)".into(),
            severity: Severity::Critical,
            pattern: r"\b((?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720|3[47][0-9]{2}|6011|65[0-9]{2}|64[4-9][0-9]|35[2-8][0-9]|30[0-5][0-9]|36[0-9]{2}|38[0-9]{2})(?:[ -]?[0-9]{3,4}){2,4})\b".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::LuhnCard),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "iban-account-number".into(),
            category: RuleCategory::Financial,
            description: "International Bank Account Number (IBAN, mod-97 validated)".into(),
            severity: Severity::High,
            pattern: r"\b([A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?)\b".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::Iban),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "us-bank-routing-number".into(),
            category: RuleCategory::Financial,
            description: "US ABA Bank Routing Number (checksum validated)".into(),
            severity: Severity::Medium,
            pattern: r#"(?i)\b(?:routing[_\-. ]?(?:number|num|no|#)?|aba[_\-. ]?routing)\b["']?\s*[:=]\s*["']?([0-9]{9})["']?"#.into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::UsRouting),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        // --- Personally Identifiable Information (PII) ---
        RuleSpec {
            id: "us-ssn".into(),
            category: RuleCategory::Pii,
            description: "US Social Security Number (AAA-GG-SSSS, SSA-validated)".into(),
            severity: Severity::Critical,
            pattern: r"\b([0-8][0-9]{2}-[0-9]{2}-[0-9]{4})\b".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::UsSsn),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "us-ssn-contextual".into(),
            category: RuleCategory::Pii,
            description: "US Social Security Number (unformatted, contextual)".into(),
            severity: Severity::Critical,
            pattern: r#"(?i)\b(?:ssn|social[_\-. ]?security(?:[_\-. ]?(?:number|num|no))?)\b["']?\s*[:=]\s*["']?([0-8][0-9]{8})["']?"#.into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::UsSsn),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "us-passport-number".into(),
            category: RuleCategory::Pii,
            description: "Passport Number (contextual)".into(),
            severity: Severity::High,
            pattern: r#"(?i)\bpassport[_\-. ]?(?:number|num|no|id|#)\b["']?\s*[:=]\s*["']?([A-Z0-9]{8,9})["']?"#.into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: None,
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "date-of-birth".into(),
            category: RuleCategory::Pii,
            description: "Date of Birth (contextual PII)".into(),
            severity: Severity::Medium,
            pattern: r#"(?i)\b(?:dob|date[_\-. ]?of[_\-. ]?birth|birth[_\-. ]?date)\b["']?\s*[:=]\s*["']?((?:19|20)[0-9]{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12][0-9]|3[01])|(?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12][0-9]|3[01])[-/](?:19|20)[0-9]{2})["']?"#.into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: None,
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "phone-number".into(),
            category: RuleCategory::Pii,
            description: "Phone Number (US/International)".into(),
            severity: Severity::Low,
            pattern: r"(?:\b(\+[1-9][0-9]{0,2}[ .-]\(?[0-9]{3}\)?[ .-][0-9]{3}[ .-][0-9]{4})\b|(?i)\b(?:phone|tel|mobile|cell)[_\-. ]?(?:number|num|no)?\b[^0-9\n]{1,6}(\(?[0-9]{3}\)?[ .-][0-9]{3}[ .-][0-9]{4})\b)".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::Phone),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
        RuleSpec {
            id: "email-address".into(),
            category: RuleCategory::Pii,
            description: "Email Address (PII)".into(),
            severity: Severity::Low,
            pattern: r"\b([A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12})\b".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: Some(ValidatorKind::Email),
            scan_mode: ScanMode::PerLine,
            preview_match_only: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids_for(engine: &RuleEngine, line: &str) -> Vec<String> {
        let cfg = crate::scanner::ScanConfig::default();
        let mut out = Vec::new();
        crate::scanner::scan_line(line, 1, "t", None, engine, &cfg, &mut out);
        out.into_iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn test_token_ending_in_dash_is_detected() {
        let engine = RuleEngine::build(false, vec![]).unwrap();
        let key = format!("{}{}", "AIza", "Sy9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2m-");
        assert_eq!(ids_for(&engine, &format!("k = \"{key}\"")), vec!["gcp-api-key"]);
    }

    #[test]
    fn test_anthropic_key_not_double_reported_as_openai() {
        let engine = RuleEngine::build(false, vec![]).unwrap();
        let key = format!("{}{}", "sk-ant-api03-", "Zx9Kp2Lm7Qr4Tv8Wz1Bn5Cd3Fg6Hj0Kl2Mn4Pq".repeat(3)); // gitleaks:allow (test fixture)
        assert_eq!(ids_for(&engine, &format!("K={key}")), vec!["anthropic-api-key"]);
    }

    #[test]
    fn test_ascii_word_boundaries() {
        assert_eq!(ascii_word_boundaries(r"\b(a\\b)\b"), r"(?-u:\b)(a\\b)(?-u:\b)");
        assert_eq!(ascii_word_boundaries(r"\d+\s"), r"\d+\s");
    }

    #[test]
    fn test_duplicate_rule_id_rejected() {
        let dup = builtin_secret_rules().remove(0);
        assert!(RuleEngine::build(true, vec![dup]).is_err());
    }
}
