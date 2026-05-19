// Application configuration: structs, TOML deserialization, validation, and blacklist loading.
use std::{fmt, fs, net::SocketAddr, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub upstream: UpstreamConfig,
    pub mapping: MappingConfig,
    pub redaction: RedactionConfig,
    pub blacklist_path: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            upstream: UpstreamConfig::default(),
            mapping: MappingConfig::default(),
            redaction: RedactionConfig::default(),
            blacklist_path: "blacklist.txt".to_string(),
        }
    }
}

impl AppConfig {
    /// Loads and validates config from an optional TOML file path; returns defaults if absent.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            tracing::info!("no config path provided, using defaults");
            return Ok(Self::default());
        };
        if !path.exists() {
            tracing::warn!("config file {} not found, using defaults", path.display());
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let config: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Validates upstream URL format and mapping TTL bounds.
    fn validate(&self) -> Result<()> {
        if let Err(err) = reqwest::Url::parse(&self.upstream.base_url) {
            return Err(anyhow::anyhow!(
                "invalid upstream base_url '{}': {err}",
                self.upstream.base_url
            ));
        }
        if self.mapping.ttl_hours > 8760 {
            return Err(anyhow::anyhow!(
                "mapping ttl_hours {} exceeds maximum of 8760 (1 year)",
                self.mapping.ttl_hours
            ));
        }
        Ok(())
    }

    /// Reads blacklist file lines, skipping blank lines and comments.
    pub fn load_blacklist(&self) -> Vec<String> {
        let path = Path::new(&self.blacklist_path);
        let Ok(raw) = fs::read_to_string(path) else {
            tracing::warn!(
                "blacklist file {} not found or unreadable, continuing with empty blacklist",
                self.blacklist_path
            );
            return Vec::new();
        };
        raw.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    pub base_url: String,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.openai.com/v1".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MappingConfig {
    pub ttl_hours: u64,
}

impl Default for MappingConfig {
    fn default() -> Self {
        Self { ttl_hours: 12 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteCategory {
    Url,
    Domain,
    Email,
    Path,
    Ip,
    PhoneNumber,
    CreditCardNumber,
    SocialSecurityNumber,
    Name,
    Address,
    Header,
    Secret,
    Blacklist,
}

/// Formats a redaction category for display in debug logs.
impl fmt::Display for RewriteCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            RewriteCategory::Url => "Url",
            RewriteCategory::Domain => "Domain",
            RewriteCategory::Email => "Email",
            RewriteCategory::Path => "Path",
            RewriteCategory::Ip => "Ip",
            RewriteCategory::PhoneNumber => "PhoneNumber",
            RewriteCategory::CreditCardNumber => "CreditCardNumber",
            RewriteCategory::SocialSecurityNumber => "SocialSecurityNumber",
            RewriteCategory::Name => "Name",
            RewriteCategory::Address => "Address",
            RewriteCategory::Header => "Header",
            RewriteCategory::Secret => "Secret",
            RewriteCategory::Blacklist => "Blacklist",
        };
        write!(f, "{name}")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionConfig {
    pub urls: bool,
    pub domains: bool,
    pub emails: bool,
    pub paths: bool,
    pub ips: bool,
    pub phone_numbers: bool,
    pub credit_card_numbers: bool,
    pub social_security_numbers: bool,
    pub names: bool,
    pub addresses: bool,
    pub headers: bool,
    pub secrets: bool,
    pub blacklist: bool,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            urls: true,
            domains: true,
            emails: true,
            paths: true,
            ips: true,
            phone_numbers: true,
            credit_card_numbers: true,
            social_security_numbers: true,
            names: true,
            addresses: true,
            headers: true,
            secrets: true,
            blacklist: true,
        }
    }
}

impl RedactionConfig {
    /// Returns whether redaction is enabled for the given category.
    pub fn enabled(&self, category: RewriteCategory) -> bool {
        match category {
            RewriteCategory::Url => self.urls,
            RewriteCategory::Domain => self.domains,
            RewriteCategory::Email => self.emails,
            RewriteCategory::Path => self.paths,
            RewriteCategory::Ip => self.ips,
            RewriteCategory::PhoneNumber => self.phone_numbers,
            RewriteCategory::CreditCardNumber => self.credit_card_numbers,
            RewriteCategory::SocialSecurityNumber => self.social_security_numbers,
            RewriteCategory::Name => self.names,
            RewriteCategory::Address => self.addresses,
            RewriteCategory::Header => self.headers,
            RewriteCategory::Secret => self.secrets,
            RewriteCategory::Blacklist => self.blacklist,
        }
    }
}

/// Returns the default bind address `127.0.0.1:8080`.
pub fn default_bind() -> SocketAddr {
    "127.0.0.1:8080"
        .parse()
        .expect("default bind address is valid")
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, RewriteCategory};

    #[test]
    fn example_config_parses_and_enables_all_redaction_categories() {
        let raw = include_str!("../privllm.example.toml");
        assert!(raw.contains("phone_numbers = true"));
        assert!(raw.contains("credit_card_numbers = true"));
        assert!(raw.contains("social_security_numbers = true"));

        let config: AppConfig = toml::from_str(raw).expect("example config parses");

        assert_eq!(config.blacklist_path, "blacklist.txt");
        assert_eq!(config.upstream.base_url, "https://api.deepseek.com/v1");
        assert_eq!(config.mapping.ttl_hours, 12);

        for category in [
            RewriteCategory::Url,
            RewriteCategory::Domain,
            RewriteCategory::Email,
            RewriteCategory::Path,
            RewriteCategory::Ip,
            RewriteCategory::PhoneNumber,
            RewriteCategory::CreditCardNumber,
            RewriteCategory::SocialSecurityNumber,
            RewriteCategory::Name,
            RewriteCategory::Address,
            RewriteCategory::Header,
            RewriteCategory::Secret,
            RewriteCategory::Blacklist,
        ] {
            assert!(config.redaction.enabled(category));
        }
    }
}
