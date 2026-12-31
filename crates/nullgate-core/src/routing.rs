use crate::transcoder::UpstreamProtocol;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

fn default_auth_header() -> String {
    "authorization".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamAuthConfig {
    #[serde(default = "default_auth_header")]
    pub header: String,
    #[serde(default)]
    pub prefix: Option<String>,
    pub env_var: String,
}

impl UpstreamAuthConfig {
    #[must_use]
    pub fn resolve_header_value(&self) -> Option<String> {
        let secret = std::env::var(&self.env_var).ok()?;
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            return None;
        }
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => Some(format!("{prefix} {trimmed}")),
            _ => Some(trimmed.to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub url: String,
    #[serde(default)]
    pub protocol: Option<UpstreamProtocol>,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default)]
    pub auth: Option<UpstreamAuthConfig>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub fallbacks: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMatch {
    #[serde(default)]
    pub route_header: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub model_glob: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
}

impl RouteMatch {
    #[must_use]
    pub fn matches(
        &self,
        path: &str,
        route_header: Option<&str>,
        model: Option<&str>,
        provider: &str,
    ) -> bool {
        if let Some(expected_header) = &self.route_header {
            let Some(actual) = route_header else {
                return false;
            };
            if !actual.eq_ignore_ascii_case(expected_header) {
                return false;
            }
        }
        if let Some(prefix) = &self.path_prefix
            && !path_matches_prefix(path, prefix)
        {
            return false;
        }
        if let Some(glob) = &self.model_glob {
            let Some(actual_model) = model else {
                return false;
            };
            if !wildcard_match(glob, actual_model) {
                return false;
            }
        }
        if let Some(expected_provider) = &self.provider
            && !provider.eq_ignore_ascii_case(expected_provider)
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub name: String,
    #[serde(rename = "match")]
    pub matcher: RouteMatch,
    pub upstream: String,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub rewrite_prefix: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub default_upstream: Option<String>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub routes: Vec<RouteRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpstream {
    pub name: String,
    pub base_url: String,
    pub target_url: String,
    pub protocol: Option<UpstreamProtocol>,
    pub default_model: Option<String>,
    pub auth: Option<UpstreamAuthConfig>,
    pub headers: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub route_name: String,
    pub rewritten_path_and_query: String,
    pub candidates: Vec<ResolvedUpstream>,
}

#[must_use]
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let clean = prefix.trim_end_matches('/');
    if clean.is_empty() {
        return path.starts_with('/');
    }
    path == clean || path.starts_with(&format!("{clean}/"))
}

fn rewrite_path_and_query(
    path_and_query: &str,
    matched_prefix: Option<&str>,
    strip_prefix: bool,
    rewrite_prefix: Option<&str>,
) -> String {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    let mut effective_path = path.to_string();
    if strip_prefix && let Some(prefix) = matched_prefix {
        let clean = prefix.trim_end_matches('/');
        if let Some(rest) = effective_path.strip_prefix(clean) {
            effective_path = if rest.is_empty() {
                "/".to_string()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
        }
    }

    if let Some(new_prefix) = rewrite_prefix {
        let clean_new = new_prefix.trim_end_matches('/');
        if !clean_new.is_empty() {
            effective_path = if effective_path == "/" {
                clean_new.to_string()
            } else {
                format!("{clean_new}{effective_path}")
            };
        }
    }

    match query {
        Some(q) => format!("{effective_path}?{q}"),
        None => effective_path,
    }
}

impl RoutingConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(default_name) = &self.default_upstream
            && !self.upstreams.contains_key(default_name)
        {
            return Err(format!("default_upstream '{default_name}' is not defined"));
        }
        for (name, cfg) in &self.upstreams {
            for fb in &cfg.fallbacks {
                if !self.upstreams.contains_key(fb) {
                    return Err(format!(
                        "upstream '{name}' references unknown fallback '{fb}'"
                    ));
                }
            }
        }
        for route in &self.routes {
            if !self.upstreams.contains_key(&route.upstream) {
                return Err(format!(
                    "route '{}' references unknown upstream '{}'",
                    route.name, route.upstream
                ));
            }
        }
        Ok(())
    }

    fn build_candidates(&self, primary_name: &str, path_and_query: &str) -> Vec<ResolvedUpstream> {
        let mut candidates = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = vec![primary_name.to_string()];

        while let Some(name) = queue.pop() {
            if !visited.insert(name.clone()) {
                continue;
            }
            let Some(cfg) = self.upstreams.get(&name) else {
                continue;
            };
            let base_url = cfg.url.trim_end_matches('/').to_string();
            let target_url = format!("{base_url}{path_and_query}");
            candidates.push(ResolvedUpstream {
                name: name.clone(),
                base_url,
                target_url,
                protocol: cfg.protocol,
                default_model: cfg.default_model.clone(),
                auth: cfg.auth.clone(),
                headers: cfg.headers.clone(),
                timeout_ms: cfg.timeout_ms,
            });
            for fb in cfg.fallbacks.iter().rev() {
                queue.push(fb.clone());
            }
        }
        candidates
    }

    #[must_use]
    pub fn resolve(
        &self,
        path_and_query: &str,
        route_header: Option<&str>,
        model: Option<&str>,
        provider: &str,
    ) -> Option<ResolvedRoute> {
        let path_only = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p);

        for rule in &self.routes {
            if rule
                .matcher
                .matches(path_only, route_header, model, provider)
            {
                let rewritten = rewrite_path_and_query(
                    path_and_query,
                    rule.matcher.path_prefix.as_deref(),
                    rule.strip_prefix,
                    rule.rewrite_prefix.as_deref(),
                );
                let candidates = self.build_candidates(&rule.upstream, &rewritten);
                if !candidates.is_empty() {
                    return Some(ResolvedRoute {
                        route_name: rule.name.clone(),
                        rewritten_path_and_query: rewritten,
                        candidates,
                    });
                }
            }
        }

        let default_name = self.default_upstream.as_deref()?;
        let candidates = self.build_candidates(default_name, path_and_query);
        if candidates.is_empty() {
            return None;
        }
        Some(ResolvedRoute {
            route_name: "default".to_string(),
            rewritten_path_and_query: path_and_query.to_string(),
            candidates,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_routing() -> RoutingConfig {
        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "openai".to_string(),
            UpstreamConfig {
                url: "https://api.openai.com".to_string(),
                protocol: Some(UpstreamProtocol::OpenAi),
                default_model: None,
                auth: Some(UpstreamAuthConfig {
                    header: "authorization".to_string(),
                    prefix: Some("Bearer".to_string()),
                    env_var: "OPENAI_API_KEY".to_string(),
                }),
                headers: BTreeMap::new(),
                fallbacks: vec!["openrouter".to_string()],
                timeout_ms: Some(15_000),
            },
        );
        upstreams.insert(
            "openrouter".to_string(),
            UpstreamConfig {
                url: "https://openrouter.ai/api".to_string(),
                protocol: Some(UpstreamProtocol::OpenAi),
                default_model: None,
                auth: None,
                headers: BTreeMap::new(),
                fallbacks: vec![],
                timeout_ms: None,
            },
        );
        upstreams.insert(
            "ollama".to_string(),
            UpstreamConfig {
                url: "http://127.0.0.1:11434".to_string(),
                protocol: Some(UpstreamProtocol::Ollama),
                default_model: Some("qwen2.5:1.5b".to_string()),
                auth: None,
                headers: BTreeMap::new(),
                fallbacks: vec![],
                timeout_ms: None,
            },
        );

        RoutingConfig {
            default_upstream: Some("ollama".to_string()),
            upstreams,
            routes: vec![
                RouteRule {
                    name: "openai-prefix".to_string(),
                    matcher: RouteMatch {
                        path_prefix: Some("/openai".to_string()),
                        ..RouteMatch::default()
                    },
                    upstream: "openai".to_string(),
                    strip_prefix: true,
                    rewrite_prefix: None,
                },
                RouteRule {
                    name: "gpt-models".to_string(),
                    matcher: RouteMatch {
                        model_glob: Some("gpt-*".to_string()),
                        ..RouteMatch::default()
                    },
                    upstream: "openai".to_string(),
                    strip_prefix: false,
                    rewrite_prefix: None,
                },
            ],
        }
    }

    #[test]
    fn resolves_prefix_strip_and_fallback_chain() {
        let routing = sample_routing();
        assert!(routing.validate().is_ok());

        let resolved = routing
            .resolve("/openai/v1/chat/completions?stream=true", None, None, "openai")
            .expect("route resolved");
        assert_eq!(resolved.route_name, "openai-prefix");
        assert_eq!(resolved.candidates.len(), 2);
        assert_eq!(
            resolved.candidates[0].target_url,
            "https://api.openai.com/v1/chat/completions?stream=true"
        );
        assert_eq!(
            resolved.candidates[1].target_url,
            "https://openrouter.ai/api/v1/chat/completions?stream=true"
        );
    }

    #[test]
    fn resolves_by_model_glob_and_falls_back_to_default_upstream() {
        let routing = sample_routing();

        let by_model = routing
            .resolve("/v1/chat/completions", None, Some("gpt-5-mini"), "openai")
            .expect("model route");
        assert_eq!(by_model.route_name, "gpt-models");
        assert_eq!(by_model.candidates[0].name, "openai");

        let by_default = routing
            .resolve("/api/chat", None, Some("qwen2.5:1.5b"), "ollama")
            .expect("default route");
        assert_eq!(by_default.route_name, "default");
        assert_eq!(by_default.candidates[0].target_url, "http://127.0.0.1:11434/api/chat");
    }

    #[test]
    fn wildcard_matching_handles_globs_without_false_prefix_match() {
        assert!(wildcard_match("claude-3*", "Claude-3-7-Sonnet"));
        assert!(wildcard_match("*gemini*", "models/gemini-2.5-pro"));
        assert!(!wildcard_match("gpt-*", "qwen2.5"));
        assert!(!path_matches_prefix("/openai-evil/v1", "/openai"));
        assert!(path_matches_prefix("/openai/v1", "/openai"));
    }
}
