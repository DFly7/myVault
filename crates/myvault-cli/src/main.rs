mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "myvault", about = "Local-first secret manager", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show vault state and secret count
    Status,
    /// Add a new secret interactively
    Add { vault_path: String },
    /// List secrets
    List {
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        provider: Option<String>,
    },
    /// Reveal a secret (always prompts)
    Get {
        vault_path: String,
        #[arg(long, help = "Copy to clipboard instead of printing")]
        copy: bool,
    },
    /// Resolve .env and run command with injected secrets
    Run {
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    /// Alias for run (1Password compat)
    Exec {
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    /// Import secrets from a .env file interactively
    Import { env_file: PathBuf },
    /// Query the audit log
    Audit {
        #[arg(long)]
        secret: Option<String>,
        #[arg(long)]
        kind: Option<String>,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("myvault=info".parse().unwrap()),
        )
        .init();

    myvault_core::config::ensure_data_dir()?;
    let db_path = myvault_core::config::db_path();
    let db = myvault_core::db::MetadataDb::open(&db_path)?;

    let cli = Cli::parse();
    match cli.command {
        Commands::Status => commands::status::run(&db)?,
        Commands::Add { vault_path } => commands::add::run(&db, &vault_path)?,
        Commands::List { tag, provider } => {
            commands::list::run(&db, tag.as_deref(), provider.as_deref())?
        }
        Commands::Get { vault_path, copy } => commands::get::run(&db, &vault_path, copy)?,
        Commands::Run { env_file, args } | Commands::Exec { env_file, args } => {
            commands::run::run(&db, &env_file, &args)?
        }
        Commands::Import { env_file } => commands::import::run(&db, &env_file)?,
        Commands::Audit { secret, kind } => {
            commands::audit::run(&db, secret.as_deref(), kind.as_deref())?
        }
    }

    Ok(())
}
