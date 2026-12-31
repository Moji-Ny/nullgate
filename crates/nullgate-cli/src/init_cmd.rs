use clap::{Args, ValueEnum};
use nullgate_core::PolicyConfig;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyPreset {
    /// Local stdio MCP firewall for AI coding agents (Cursor, Claude Code, Windsurf, Cline, Roo Code)
    McpDev,
    /// Strict MCP zero-trust policy with tight tool allowlists and baseline pinning
    McpStrict,
    /// Universal multi-provider AI gateway (OpenAI / Anthropic / Gemini / Ollama failover & transcoding)
    Gateway,
    /// Hardened production LLM firewall policy with redaction and compliance guardrails
    Prod,
    /// Horizontal HA cluster policy (PostgreSQL + Redis + SIEM webhooks + FinOps)
    Enterprise,
    /// Minimal starter firewall policy for quick local experimentation
    Default,
}

impl PolicyPreset {
    const ALL: [Self; 6] = [
        Self::McpDev,
        Self::McpStrict,
        Self::Gateway,
        Self::Prod,
        Self::Enterprise,
        Self::Default,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::McpDev => "mcp-dev",
            Self::McpStrict => "mcp-strict",
            Self::Gateway => "gateway",
            Self::Prod => "prod",
            Self::Enterprise => "enterprise",
            Self::Default => "default",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::McpDev => "Local stdio MCP firewall for coding agents (Cursor, Claude, VS Code, Cline, Roo Code)",
            Self::McpStrict => "Zero-trust strict MCP policy with tight allowlists and rug-pull pinning",
            Self::Gateway => "Universal multi-provider AI gateway (OpenAI/Anthropic/Gemini/Ollama)",
            Self::Prod => "Hardened production LLM & agent firewall with PII/secret redaction",
            Self::Enterprise => "Clustered HA policy with PostgreSQL, Redis, SIEM, and FinOps controls",
            Self::Default => "Minimal starter firewall policy for quick local setup",
        }
    }

    pub const fn template_yaml(self) -> &'static str {
        match self {
            Self::McpDev => include_str!("../templates/mcp-stdio-dev.yaml"),
            Self::McpStrict => include_str!("../templates/mcp-strict.yaml"),
            Self::Gateway => include_str!("../templates/universal-gateway.yaml"),
            Self::Prod => include_str!("../templates/prod-firewall.yaml"),
            Self::Enterprise => include_str!("../templates/cluster-enterprise.yaml"),
            Self::Default => include_str!("../templates/default-firewall.yaml"),
        }
    }

    fn next_step_hint(self, output_path: &Path) -> String {
        let p = output_path.display();
        match self {
            Self::McpDev | Self::McpStrict => format!(
                "nullgate mcp-protect --auto --policy {p} --baseline-file ~/.nullgate/mcp-baselines.json"
            ),
            Self::Gateway | Self::Prod | Self::Enterprise | Self::Default => {
                format!("nullgate proxy --policy {p} --listen 127.0.0.1:8080")
            }
        }
    }
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Policy preset to generate (if omitted in an interactive terminal, launches a guided wizard)
    #[arg(long, value_enum)]
    pub preset: Option<PolicyPreset>,

    /// Destination YAML file path
    #[arg(short, long, default_value = "nullgate.yaml")]
    pub output: PathBuf,

    /// Overwrite the destination file if it already exists
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Print the generated YAML to stdout without writing a file
    #[arg(long, default_value_t = false)]
    pub stdout: bool,

    /// List all built-in policy presets and exit
    #[arg(long, default_value_t = false)]
    pub list: bool,
}

fn prompt_interactive(default_output: &Path) -> Result<(PolicyPreset, PathBuf), String> {
    println!("NullGate Interactive Policy Setup (v{})", env!("CARGO_PKG_VERSION"));
    println!("Select a security preset:");
    for (idx, preset) in PolicyPreset::ALL.iter().enumerate() {
        println!(
            "  {}) {:10} - {}",
            idx + 1,
            preset.slug(),
            preset.description()
        );
    }

    print!("Preset [1-{}] (default 1): ", PolicyPreset::ALL.len());
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut choice = String::new();
    io::stdin()
        .read_line(&mut choice)
        .map_err(|e| e.to_string())?;
    let trimmed = choice.trim();
    let preset = if trimmed.is_empty() {
        PolicyPreset::McpDev
    } else if let Ok(num) = trimmed.parse::<usize>()
        && (1..=PolicyPreset::ALL.len()).contains(&num)
    {
        PolicyPreset::ALL[num - 1]
    } else {
        PolicyPreset::ALL
            .iter()
            .copied()
            .find(|p| p.slug().eq_ignore_ascii_case(trimmed))
            .ok_or_else(|| format!("invalid preset selection '{trimmed}'"))?
    };

    print!("Output path [{}]: ", default_output.display());
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut path_input = String::new();
    io::stdin()
        .read_line(&mut path_input)
        .map_err(|e| e.to_string())?;
    let out_path = if path_input.trim().is_empty() {
        default_output.to_path_buf()
    } else {
        PathBuf::from(path_input.trim())
    };

    Ok((preset, out_path))
}

pub fn write_preset_to_path(
    preset: PolicyPreset,
    output: &Path,
    force: bool,
) -> Result<(), String> {
    if output.exists() && !force {
        return Err(format!(
            "refusing to overwrite existing file '{}' (pass --force to replace)",
            output.display()
        ));
    }
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(output, preset.template_yaml()).map_err(|e| e.to_string())?;
    PolicyConfig::from_yaml_file(output).map_err(|e| {
        format!(
            "generated preset '{}' failed policy validation: {e}",
            preset.slug()
        )
    })?;
    Ok(())
}

pub fn run_init_command(
    args: InitArgs,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if args.list {
        println!("Available NullGate policy presets:");
        for preset in PolicyPreset::ALL {
            println!("  - {:10}  {}", preset.slug(), preset.description());
        }
        return Ok(());
    }

    let (preset, output) = match args.preset {
        Some(p) => (p, args.output),
        None if !args.stdout && io::stdin().is_terminal() => prompt_interactive(&args.output)?,
        None => (PolicyPreset::McpDev, args.output),
    };

    if args.stdout {
        print!("{}", preset.template_yaml());
        return Ok(());
    }

    write_preset_to_path(preset, &output, args.force)?;
    println!("Initialized NullGate policy:");
    println!("  Preset:    {}", preset.slug());
    println!("  File:      {}", output.display());
    println!("  Validated: OK");
    println!("\nNext step:");
    println!("  {}", preset.next_step_hint(&output));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("nullgate-init-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn all_presets_write_and_validate_cleanly() {
        let dir = temp_dir("all-presets");
        for preset in PolicyPreset::ALL {
            let out = dir.join(format!("{}.yaml", preset.slug()));
            write_preset_to_path(preset, &out, false)
                .unwrap_or_else(|e| panic!("preset {} failed: {e}", preset.slug()));
            PolicyConfig::from_yaml_file(&out)
                .unwrap_or_else(|e| panic!("preset {} reload failed: {e}", preset.slug()));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_overwrite_without_force_and_allows_with_force() {
        let dir = temp_dir("overwrite");
        let out = dir.join("nullgate.yaml");
        write_preset_to_path(PolicyPreset::McpDev, &out, false).expect("initial write");
        let err = write_preset_to_path(PolicyPreset::McpStrict, &out, false)
            .expect_err("should refuse overwrite without --force");
        assert!(err.contains("--force"));
        write_preset_to_path(PolicyPreset::McpStrict, &out, true).expect("overwrite with --force");
        let content = std::fs::read_to_string(&out).expect("read");
        assert_eq!(content, PolicyPreset::McpStrict.template_yaml());
        let _ = std::fs::remove_dir_all(dir);
    }
}
