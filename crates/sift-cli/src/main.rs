//! Thin CLI harness for Sift (`sift`).

use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use sift_core::Config;
use sift_mcp::TOOL_CATALOG;

#[derive(Debug, Parser)]
#[command(
    name = "sift",
    version,
    about = "Local IMAP/SMTP MCP server and CLI for inbox curation and folder management"
)]
struct Cli {
    /// Path to a Sift TOML config file (defaults to built-in Proton Mail Bridge settings).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the MCP tool catalog exposed by Sift.
    Tools,
    /// Validate configuration and display the effective IMAP/SMTP endpoints.
    Doctor,
    /// Run the stdio MCP server (lands in Step 2).
    Serve,
}

fn load_config(path: Option<&PathBuf>) -> Result<Config> {
    match path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read config '{}'", path.display()))?;
            Config::from_toml(&raw)
                .with_context(|| format!("invalid config in '{}'", path.display()))
        }
        None => {
            let cfg = Config::default();
            cfg.validate()?;
            Ok(cfg)
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Tools => {
            for tool in TOOL_CATALOG {
                let access = if tool.mutates { "write" } else { "read" };
                println!("{:<22} [{:<5}] {}", tool.name, access, tool.summary);
            }
            Ok(())
        }
        Command::Doctor => {
            let cfg = load_config(cli.config.as_ref())?;
            println!("profile: {:?}", cfg.profile);
            println!(
                "imap:    {}:{} ({:?})",
                cfg.imap.host, cfg.imap.port, cfg.imap.tls
            );
            println!(
                "smtp:    {}:{} ({:?})",
                cfg.smtp.host, cfg.smtp.port, cfg.smtp.tls
            );
            println!(
                "safety:  trash='{}', batch_size={}, dry_run_by_default={}",
                cfg.safety.trash_folder, cfg.safety.batch_size, cfg.safety.dry_run_by_default
            );
            Ok(())
        }
        Command::Serve => {
            bail!("MCP stdio server is not wired yet (planned for Step 2; see docs/design.md)");
        }
    }
}
