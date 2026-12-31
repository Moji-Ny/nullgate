use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredMcpConfig {
    pub client: String,
    pub scope: String,
    pub path: PathBuf,
    pub container_key: String,
    pub server_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveryEnv {
    pub cwd: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub is_macos: bool,
    pub is_windows: bool,
}

impl DiscoveryEnv {
    pub fn from_system() -> Self {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
        Self {
            cwd: std::env::current_dir().ok(),
            home,
            appdata,
            xdg_config_home,
            is_macos: cfg!(target_os = "macos"),
            is_windows: cfg!(windows),
        }
    }
}

pub fn discover_mcp_configs() -> Vec<DiscoveredMcpConfig> {
    discover_mcp_configs_with_env(&DiscoveryEnv::from_system())
}

pub fn discover_mcp_configs_with_env(env: &DiscoveryEnv) -> Vec<DiscoveredMcpConfig> {
    let mut candidates: Vec<(&'static str, &'static str, PathBuf)> = Vec::new();

    if let Some(ref cwd) = env.cwd {
        candidates.push(("Claude Code", "project", cwd.join(".mcp.json")));
        candidates.push(("Cursor", "project", cwd.join(".cursor").join("mcp.json")));
        candidates.push(("VS Code", "project", cwd.join(".vscode").join("mcp.json")));
        candidates.push(("Windsurf", "project", cwd.join(".windsurf").join("mcp.json")));
    }

    if let Some(ref home) = env.home {
        candidates.push(("Cursor", "user", home.join(".cursor").join("mcp.json")));
        candidates.push(("Claude Code", "user", home.join(".claude.json")));
        candidates.push((
            "Windsurf",
            "user",
            home.join(".codeium").join("windsurf").join("mcp_config.json"),
        ));

        if env.is_macos {
            let app_support = home.join("Library").join("Application Support");
            candidates.push((
                "Claude Desktop",
                "user",
                app_support.join("Claude").join("claude_desktop_config.json"),
            ));
            candidates.push((
                "VS Code",
                "user",
                app_support.join("Code").join("User").join("mcp.json"),
            ));
        } else if !env.is_windows {
            let xdg = env
                .xdg_config_home
                .clone()
                .unwrap_or_else(|| home.join(".config"));
            candidates.push((
                "Claude Desktop",
                "user",
                xdg.join("Claude").join("claude_desktop_config.json"),
            ));
            candidates.push((
                "VS Code",
                "user",
                xdg.join("Code").join("User").join("mcp.json"),
            ));
        }
    }

    if env.is_windows
        && let Some(ref appdata) = env.appdata
    {
        candidates.push((
            "Claude Desktop",
            "user",
            appdata.join("Claude").join("claude_desktop_config.json"),
        ));
        candidates.push((
            "VS Code",
            "user",
            appdata.join("Code").join("User").join("mcp.json"),
        ));
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut found = Vec::new();

    for (client, scope, path) in candidates {
        if !path.is_file() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen.insert(canonical) {
            continue;
        }
        if let Some((container_key, server_count)) = inspect_mcp_config_file(&path) {
            found.push(DiscoveredMcpConfig {
                client: client.to_string(),
                scope: scope.to_string(),
                path,
                container_key,
                server_count,
            });
        }
    }

    found
}

fn inspect_mcp_config_file(path: &Path) -> Option<(String, usize)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    let obj = doc.as_object()?;
    for key in ["mcpServers", "servers"] {
        if let Some(servers) = obj.get(key).and_then(Value::as_object) {
            return Some((key.to_string(), servers.len()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("nullgate-discovery-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn discovers_project_and_user_configs_across_os_layouts() {
        let root = make_temp_root("cross-os");
        let cwd = root.join("workspace");
        let home = root.join("home");
        let appdata = root.join("appdata");

        std::fs::create_dir_all(cwd.join(".cursor")).expect("mkdir");
        std::fs::create_dir_all(home.join(".config").join("Claude")).expect("mkdir");
        std::fs::create_dir_all(appdata.join("Claude")).expect("mkdir");

        std::fs::write(
            cwd.join(".mcp.json"),
            serde_json::to_string(&json!({"mcpServers": {"fs": {"command": "npx"}}})).expect("json"),
        )
        .expect("write");
        std::fs::write(
            home.join(".claude.json"),
            serde_json::to_string(&json!({"theme": "dark"})).expect("json"),
        )
        .expect("write non-mcp claude json");
        std::fs::write(
            home.join(".config").join("Claude").join("claude_desktop_config.json"),
            serde_json::to_string(&json!({"mcpServers": {"gh": {"command": "uvx"}}})).expect("json"),
        )
        .expect("write");
        std::fs::write(
            appdata.join("Claude").join("claude_desktop_config.json"),
            serde_json::to_string(&json!({"mcpServers": {"win-fs": {"command": "npx"}}})).expect("json"),
        )
        .expect("write");

        let linux_env = DiscoveryEnv {
            cwd: Some(cwd.clone()),
            home: Some(home.clone()),
            appdata: Some(appdata.clone()),
            xdg_config_home: None,
            is_macos: false,
            is_windows: false,
        };
        let linux_found = discover_mcp_configs_with_env(&linux_env);
        assert_eq!(linux_found.len(), 2);
        assert!(linux_found.iter().any(|c| c.client == "Claude Code" && c.scope == "project"));
        assert!(linux_found.iter().any(|c| c.client == "Claude Desktop" && c.scope == "user"));

        let win_env = DiscoveryEnv {
            cwd: Some(cwd),
            home: Some(home),
            appdata: Some(appdata),
            xdg_config_home: None,
            is_macos: false,
            is_windows: true,
        };
        let win_found = discover_mcp_configs_with_env(&win_env);
        assert_eq!(win_found.len(), 2);
        assert!(
            win_found
                .iter()
                .any(|c| c.client == "Claude Desktop" && c.path.to_string_lossy().contains("appdata"))
        );

        let _ = std::fs::remove_dir_all(root);
    }
}
