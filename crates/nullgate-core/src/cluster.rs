use serde::{Deserialize, Serialize};

fn default_redis_key_prefix() -> String {
    "nullgate".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConfig {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub postgres_url: Option<String>,
    #[serde(default)]
    pub postgres_url_env: Option<String>,
    #[serde(default)]
    pub redis_url: Option<String>,
    #[serde(default)]
    pub redis_url_env: Option<String>,
    #[serde(default = "default_redis_key_prefix")]
    pub redis_key_prefix: String,
    #[serde(default)]
    pub require_enterprise_license: bool,
    #[serde(default)]
    pub fail_open_on_state_error: bool,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node_id: None,
            postgres_url: None,
            postgres_url_env: None,
            redis_url: None,
            redis_url_env: None,
            redis_key_prefix: default_redis_key_prefix(),
            require_enterprise_license: false,
            fail_open_on_state_error: false,
        }
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<(), String> {
        let prefix = self.redis_key_prefix.trim();
        if prefix.is_empty() || prefix.chars().any(char::is_whitespace) {
            return Err(
                "cluster.redis_key_prefix must be non-empty and contain no whitespace".to_string(),
            );
        }
        if let Some(pg) = self.postgres_url.as_deref() {
            let trimmed = pg.trim();
            if !(trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://")) {
                return Err(
                    "cluster.postgres_url must start with 'postgres://' or 'postgresql://'"
                        .to_string(),
                );
            }
        }
        if let Some(rd) = self.redis_url.as_deref() {
            let trimmed = rd.trim();
            if !(trimmed.starts_with("redis://") || trimmed.starts_with("rediss://")) {
                return Err(
                    "cluster.redis_url must start with 'redis://' or 'rediss://'".to_string(),
                );
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_node_id(&self) -> String {
        if let Some(id) = self.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return id.to_string();
        }
        std::env::var("NULLGATE_NODE_ID")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "node-local".to_string())
    }

    #[must_use]
    pub fn resolve_postgres_url(&self) -> Option<String> {
        if let Some(u) = self
            .postgres_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(u.to_string());
        }
        if let Some(env_var) = &self.postgres_url_env
            && let Ok(val) = std::env::var(env_var)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("NULLGATE_POSTGRES_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    #[must_use]
    pub fn resolve_redis_url(&self) -> Option<String> {
        if let Some(u) = self
            .redis_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(u.to_string());
        }
        if let Some(env_var) = &self.redis_url_env
            && let Ok(val) = std::env::var(env_var)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("NULLGATE_REDIS_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[must_use]
pub fn mask_url_credentials(raw_url: &str) -> String {
    let Some((scheme, rest)) = raw_url.split_once("://") else {
        return raw_url.to_string();
    };
    let Some((userinfo, host_and_path)) = rest.rsplit_once('@') else {
        return raw_url.to_string();
    };
    if let Some((user, _pass)) = userinfo.split_once(':') {
        format!("{scheme}://{user}:***@{host_and_path}")
    } else {
        format!("{scheme}://***@{host_and_path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cluster_urls_and_key_prefix() {
        let ok = ClusterConfig {
            postgres_url: Some("postgresql://nullgate:secret@pg.internal:5432/nullgate".to_string()),
            redis_url: Some("rediss://:redispass@redis.internal:6379/0".to_string()),
            redis_key_prefix: "ng-prod".to_string(),
            ..ClusterConfig::default()
        };
        assert!(ok.validate().is_ok());

        let bad_pg = ClusterConfig {
            postgres_url: Some("mysql://host/db".to_string()),
            ..ClusterConfig::default()
        };
        assert!(bad_pg.validate().is_err());

        let bad_redis = ClusterConfig {
            redis_url: Some("http://localhost:6379".to_string()),
            ..ClusterConfig::default()
        };
        assert!(bad_redis.validate().is_err());

        let bad_prefix = ClusterConfig {
            redis_key_prefix: "bad prefix".to_string(),
            ..ClusterConfig::default()
        };
        assert!(bad_prefix.validate().is_err());
    }

    #[test]
    fn masks_passwords_in_connection_urls_without_hiding_hosts() {
        assert_eq!(
            mask_url_credentials("postgres://admin:supersecret@db.internal:5432/nullgate"),
            "postgres://admin:***@db.internal:5432/nullgate"
        );
        assert_eq!(
            mask_url_credentials("rediss://:tok123@redis.internal:6379/0"),
            "rediss://:***@redis.internal:6379/0"
        );
        assert_eq!(
            mask_url_credentials("redis://127.0.0.1:6379/0"),
            "redis://127.0.0.1:6379/0"
        );
    }
}
