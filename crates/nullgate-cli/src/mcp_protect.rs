use crate::mcp_discovery::discover_mcp_configs;
use clap::Args;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Args)]
pub struct McpProtectArgs {
    /// Path to MCP client config JSON (.cursor/mcp.json, .mcp.json, claude_desktop_config.json)
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Auto-discover and protect all local MCP client configs across Linux, macOS, and Windows
    #[arg(long, default_value_t = false)]
    pub auto: bool,

    /// Optional NullGate policy YAML path to embed in wrapped server arguments
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional shared baseline JSON file path for rug-pull detection across restarts
    #[arg(long)]
    pub baseline_file: Option<PathBuf>,

    /// Optional JSONL audit log file path for wrapped stdio servers
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Optional NullGate proxy base URL for live dashboard telemetry (e.g. http://127.0.0.1:8080)
    #[arg(long)]
    pub telemetry_url: Option<String>,

    /// Optional admin token for live dashboard telemetry
    #[arg(long)]
    pub telemetry_token: Option<String>,

    /// NullGate CLI executable name or absolute path to invoke
    #[arg(long, default_value = "nullgate")]
    pub nullgate_bin: String,

    /// Restrict wrap/unwrap operation to specific server names (repeatable)
    #[arg(long = "server")]
    pub servers: Vec<String>,

    /// Unwrap previously NullGate-protected servers back to their original commands
    #[arg(long, default_value_t = false)]
    pub unwrap: bool,

    /// Preview changes without writing to disk or creating a backup
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Skip creating a .nullgate.bak backup file before modifying the config
    #[arg(long, default_value_t = false)]
    pub no_backup: bool,

    /// Emit machine-readable JSON summary on stdout
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ProtectOptions {
    pub nullgate_bin: String,
    pub policy: Option<String>,
    pub baseline_file: Option<String>,
    pub audit_log: Option<String>,
    pub telemetry_url: Option<String>,
    pub telemetry_token: Option<String>,
    pub filter_servers: HashSet<String>,
    pub unwrap: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProtectSummary {
    pub container_key: String,
    pub wrapped: Vec<String>,
    pub unwrapped: Vec<String>,
    pub already_wrapped: Vec<String>,
    pub skipped_remote: Vec<String>,
    pub skipped_unfiltered: Vec<String>,
    pub skipped_not_wrapped: Vec<String>,
}

impl ProtectSummary {
    fn changed_count(&self) -> usize {
        self.wrapped.len() + self.unwrapped.len()
    }
}

fn binary_stem(cmd: &str) -> String {
    let raw = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    raw.strip_suffix(".exe")
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn is_nullgate_binary(cmd: &str, configured_bin: &str) -> bool {
    let stem = binary_stem(cmd);
    let configured_stem = binary_stem(configured_bin);
    stem == "nullgate" || stem == "nullgate-cli" || stem == configured_stem
}

fn extract_string_args(entry: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(val) = entry.get("args") else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err("server 'args' field must be an array of strings".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("server 'args' array must contain only strings".to_string());
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn is_wrapped_entry(cmd: &str, args: &[String], configured_bin: &str) -> bool {
    is_nullgate_binary(cmd, configured_bin)
        && args.first().map(String::as_str) == Some("mcp-wrap")
        && args.iter().any(|a| a == "--")
}

pub fn transform_mcp_config(
    root: &mut Value,
    opts: &ProtectOptions,
) -> Result<ProtectSummary, String> {
    let Some(root_obj) = root.as_object_mut() else {
        return Err("MCP config root must be a JSON object".to_string());
    };

    let container_key = if root_obj.contains_key("mcpServers") {
        "mcpServers".to_string()
    } else if root_obj.contains_key("servers") {
        "servers".to_string()
    } else {
        return Err(
            "config does not contain an 'mcpServers' or 'servers' object".to_string(),
        );
    };

    let Some(servers_obj) = root_obj
        .get_mut(&container_key)
        .and_then(Value::as_object_mut)
    else {
        return Err(format!("'{container_key}' must be a JSON object"));
    };

    let mut summary = ProtectSummary {
        container_key,
        ..ProtectSummary::default()
    };

    let mut server_names: Vec<String> = servers_obj.keys().cloned().collect();
    server_names.sort();

    for name in server_names {
        if !opts.filter_servers.is_empty() && !opts.filter_servers.contains(&name) {
            summary.skipped_unfiltered.push(name);
            continue;
        }

        let Some(entry) = servers_obj.get_mut(&name).and_then(Value::as_object_mut) else {
            continue;
        };

        let Some(cmd) = entry
            .get("command")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        else {
            summary.skipped_remote.push(name);
            continue;
        };

        let orig_args = extract_string_args(entry)
            .map_err(|e| format!("server '{name}': {e}"))?;

        if opts.unwrap {
            if !is_wrapped_entry(&cmd, &orig_args, &opts.nullgate_bin) {
                summary.skipped_not_wrapped.push(name);
                continue;
            }
            let Some(sep_idx) = orig_args.iter().position(|a| a == "--") else {
                summary.skipped_not_wrapped.push(name);
                continue;
            };
            let remainder = &orig_args[sep_idx + 1..];
            let Some((orig_cmd, rest_args)) = remainder.split_first() else {
                return Err(format!(
                    "server '{name}': wrapped args missing original command after '--'"
                ));
            };
            entry.insert("command".to_string(), Value::String(orig_cmd.clone()));
            entry.insert(
                "args".to_string(),
                Value::Array(
                    rest_args
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            );
            summary.unwrapped.push(name);
        } else {
            if is_wrapped_entry(&cmd, &orig_args, &opts.nullgate_bin) {
                summary.already_wrapped.push(name);
                continue;
            }
            let mut wrapped_args = vec![
                "mcp-wrap".to_string(),
                "--server-name".to_string(),
                name.clone(),
            ];
            if let Some(ref policy) = opts.policy {
                wrapped_args.push("--policy".to_string());
                wrapped_args.push(policy.clone());
            }
            if let Some(ref baseline) = opts.baseline_file {
                wrapped_args.push("--baseline-file".to_string());
                wrapped_args.push(baseline.clone());
            }
            if let Some(ref audit) = opts.audit_log {
                wrapped_args.push("--audit-log".to_string());
                wrapped_args.push(audit.clone());
            }
            if let Some(ref telemetry_url) = opts.telemetry_url {
                wrapped_args.push("--telemetry-url".to_string());
                wrapped_args.push(telemetry_url.clone());
            }
            if let Some(ref telemetry_token) = opts.telemetry_token {
                wrapped_args.push("--telemetry-token".to_string());
                wrapped_args.push(telemetry_token.clone());
            }
            wrapped_args.push("--".to_string());
            wrapped_args.push(cmd);
            wrapped_args.extend(orig_args);

            entry.insert(
                "command".to_string(),
                Value::String(opts.nullgate_bin.clone()),
            );
            entry.insert(
                "args".to_string(),
                Value::Array(wrapped_args.into_iter().map(Value::String).collect()),
            );
            summary.wrapped.push(name);
        }
    }

    Ok(summary)
}

fn backup_path_for(config: &Path) -> PathBuf {
    let mut os = config.as_os_str().to_os_string();
    os.push(".nullgate.bak");
    PathBuf::from(os)
}

fn atomic_write_json(
    path: &Path,
    value: &Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut formatted = serde_json::to_string_pretty(value)?;
    formatted.push('\n');
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".nullgate.tmp");
    let tmp_path = PathBuf::from(tmp_os);
    std::fs::write(&tmp_path, formatted)?;
    #[cfg(windows)]
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn run_mcp_protect_command(
    args: McpProtectArgs,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut targets: Vec<PathBuf> = Vec::new();
    if let Some(cfg) = args.config {
        if !cfg.exists() {
            return Err(format!("MCP config file not found: {}", cfg.display()).into());
        }
        targets.push(cfg);
    }
    if args.auto {
        for d in discover_mcp_configs() {
            if !targets.contains(&d.path) {
                targets.push(d.path);
            }
        }
    }
    if targets.is_empty() {
        return Err(
            "no MCP config specified or discovered (pass --config <path> or --auto)".into(),
        );
    }

    let opts = ProtectOptions {
        nullgate_bin: args.nullgate_bin,
        policy: args.policy.map(|p| p.to_string_lossy().into_owned()),
        baseline_file: args.baseline_file.map(|p| p.to_string_lossy().into_owned()),
        audit_log: args.audit_log.map(|p| p.to_string_lossy().into_owned()),
        telemetry_url: args.telemetry_url,
        telemetry_token: args.telemetry_token,
        filter_servers: args.servers.into_iter().collect(),
        unwrap: args.unwrap,
    };

    let mut json_results = Vec::new();
    for config_path in &targets {
        let raw = std::fs::read_to_string(config_path)?;
        let mut doc: Value = serde_json::from_str(&raw)?;
        let summary = transform_mcp_config(&mut doc, &opts)?;

        let mut backup_created: Option<PathBuf> = None;
        let wrote_file = !args.dry_run && summary.changed_count() > 0;
        if wrote_file {
            if !args.no_backup {
                let bak = backup_path_for(config_path);
                std::fs::copy(config_path, &bak)?;
                backup_created = Some(bak);
            }
            atomic_write_json(config_path, &doc)?;
        }

        if args.json {
            json_results.push(json!({
                "config": config_path.display().to_string(),
                "mode": if opts.unwrap { "unwrap" } else { "wrap" },
                "dry_run": args.dry_run,
                "wrote_file": wrote_file,
                "backup": backup_created.as_ref().map(|p| p.display().to_string()),
                "container_key": summary.container_key,
                "wrapped": summary.wrapped,
                "unwrapped": summary.unwrapped,
                "already_wrapped": summary.already_wrapped,
                "skipped_remote": summary.skipped_remote,
                "skipped_unfiltered": summary.skipped_unfiltered,
                "skipped_not_wrapped": summary.skipped_not_wrapped,
                "preview": if args.dry_run { Some(&doc) } else { None },
            }));
        } else {
            let mode_label = if opts.unwrap { "Unwrap" } else { "Protect" };
            println!("NullGate MCP Config {mode_label}");
            println!("  Config:          {}", config_path.display());
            if let Some(bak) = backup_created {
                println!("  Backup:          {}", bak.display());
            }
            if !summary.wrapped.is_empty() {
                println!("  Wrapped:         {}", summary.wrapped.join(", "));
            }
            if !summary.unwrapped.is_empty() {
                println!("  Unwrapped:       {}", summary.unwrapped.join(", "));
            }
            if !summary.already_wrapped.is_empty() {
                println!("  Already wrapped: {}", summary.already_wrapped.join(", "));
            }
            if !summary.skipped_remote.is_empty() {
                println!("  Skipped remote:  {}", summary.skipped_remote.join(", "));
            }
            if !summary.skipped_not_wrapped.is_empty() {
                println!(
                    "  Not wrapped:     {}",
                    summary.skipped_not_wrapped.join(", ")
                );
            }
            if args.dry_run {
                println!("\n--- Dry-run preview ---\n{}", serde_json::to_string_pretty(&doc)?);
            } else if !wrote_file {
                println!("  Status:          No changes required.");
            } else {
                println!("  Status:          Updated successfully.");
            }
        }
    }

    if args.json {
        if json_results.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&json_results[0])?);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "configs": json_results }))?
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nullgate_core::PolicyConfig;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_cursor_config() -> Value {
        json!({
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
                    "env": { "NODE_ENV": "production" }
                },
                "github": {
                    "command": "uvx",
                    "args": ["mcp-server-github"]
                },
                "remote-docs": {
                    "url": "https://mcp.example.com/sse"
                }
            }
        })
    }

    fn default_opts(unwrap: bool) -> ProtectOptions {
        ProtectOptions {
            nullgate_bin: "nullgate".to_string(),
            policy: Some("/etc/nullgate/mcp-stdio-dev.yaml".to_string()),
            baseline_file: Some("/var/lib/nullgate/baselines.json".to_string()),
            audit_log: None,
            telemetry_url: Some("http://127.0.0.1:8080".to_string()),
            telemetry_token: None,
            filter_servers: HashSet::new(),
            unwrap,
        }
    }

    #[test]
    fn wraps_stdio_servers_skips_remote_and_preserves_env() {
        let mut cfg = sample_cursor_config();
        let summary = transform_mcp_config(&mut cfg, &default_opts(false)).expect("wrap");

        assert_eq!(summary.container_key, "mcpServers");
        assert_eq!(summary.wrapped, vec!["filesystem", "github"]);
        assert_eq!(summary.skipped_remote, vec!["remote-docs"]);

        let fs = &cfg["mcpServers"]["filesystem"];
        assert_eq!(fs["command"], "nullgate");
        assert_eq!(fs["env"]["NODE_ENV"], "production");
        assert_eq!(
            fs["args"],
            json!([
                "mcp-wrap",
                "--server-name",
                "filesystem",
                "--policy",
                "/etc/nullgate/mcp-stdio-dev.yaml",
                "--baseline-file",
                "/var/lib/nullgate/baselines.json",
                "--telemetry-url",
                "http://127.0.0.1:8080",
                "--",
                "npx",
                "-y",
                "@modelcontextprotocol/server-filesystem",
                "/workspace"
            ])
        );
        assert_eq!(cfg["mcpServers"]["remote-docs"]["url"], "https://mcp.example.com/sse");
    }

    #[test]
    fn wrap_is_idempotent_and_unwrap_restores_exact_original() {
        let original = sample_cursor_config();
        let mut cfg = original.clone();

        let first = transform_mcp_config(&mut cfg, &default_opts(false)).expect("first wrap");
        assert_eq!(first.wrapped.len(), 2);

        let second = transform_mcp_config(&mut cfg, &default_opts(false)).expect("second wrap");
        assert!(second.wrapped.is_empty());
        assert_eq!(second.already_wrapped, vec!["filesystem", "github"]);

        let unwrapped = transform_mcp_config(&mut cfg, &default_opts(true)).expect("unwrap");
        assert_eq!(unwrapped.unwrapped, vec!["filesystem", "github"]);
        assert_eq!(cfg, original);
    }

    #[test]
    fn supports_vscode_servers_container_and_server_filter() {
        let mut cfg = json!({
            "servers": {
                "alpha": { "command": "node", "args": ["alpha.js"] },
                "beta": { "command": "node", "args": ["beta.js"] }
            }
        });
        let mut opts = default_opts(false);
        opts.filter_servers.insert("alpha".to_string());

        let summary = transform_mcp_config(&mut cfg, &opts).expect("filtered wrap");
        assert_eq!(summary.container_key, "servers");
        assert_eq!(summary.wrapped, vec!["alpha"]);
        assert_eq!(summary.skipped_unfiltered, vec!["beta"]);
        assert_eq!(cfg["servers"]["alpha"]["command"], "nullgate");
        assert_eq!(cfg["servers"]["beta"]["command"], "node");
    }

    #[test]
    fn dry_run_leaves_file_untouched_and_real_run_writes_backup() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let cfg_path = std::env::temp_dir().join(format!("nullgate-mcp-protect-{nanos}.json"));
        let original_text = serde_json::to_string_pretty(&sample_cursor_config()).expect("json");
        std::fs::write(&cfg_path, &original_text).expect("write temp config");

        run_mcp_protect_command(McpProtectArgs {
            config: Some(cfg_path.clone()),
            auto: false,
            policy: None,
            baseline_file: None,
            audit_log: None,
            telemetry_url: None,
            telemetry_token: None,
            nullgate_bin: "nullgate".to_string(),
            servers: vec![],
            unwrap: false,
            dry_run: true,
            no_backup: false,
            json: true,
        })
        .expect("dry run");

        assert_eq!(std::fs::read_to_string(&cfg_path).expect("read"), original_text);
        let bak_path = backup_path_for(&cfg_path);
        assert!(!bak_path.exists());

        run_mcp_protect_command(McpProtectArgs {
            config: Some(cfg_path.clone()),
            auto: false,
            policy: Some(PathBuf::from("policies/mcp-stdio-dev.yaml")),
            baseline_file: None,
            audit_log: None,
            telemetry_url: None,
            telemetry_token: None,
            nullgate_bin: "nullgate".to_string(),
            servers: vec![],
            unwrap: false,
            dry_run: false,
            no_backup: false,
            json: true,
        })
        .expect("real run");

        assert!(bak_path.exists());
        assert_eq!(std::fs::read_to_string(&bak_path).expect("bak"), original_text);
        let updated: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).expect("updated"))
                .expect("valid json");
        assert_eq!(updated["mcpServers"]["filesystem"]["command"], "nullgate");

        let _ = std::fs::remove_file(cfg_path);
        let _ = std::fs::remove_file(bak_path);
    }

    #[test]
    fn bundled_mcp_stdio_dev_policy_loads_and_validates() {
        let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../policies/mcp-stdio-dev.yaml");
        let cfg = PolicyConfig::from_yaml_file(&policy_path)
            .expect("policies/mcp-stdio-dev.yaml must load cleanly");
        assert_eq!(cfg.name, "mcp-stdio-dev");
        assert!(cfg.mcp.is_some());
        assert!(cfg.session.as_ref().is_some_and(|s| s.enabled));
    }
}
