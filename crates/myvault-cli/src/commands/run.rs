use anyhow::{bail, Context, Result};
use myvault_core::{
    audit::{AccessKind, AuditContext, write_audit_entry},
    db::MetadataDb,
    env_file::parse_env_file,
    env_file::EnvValue,
    keychain,
    spawner::run_with_env_owned,
};
use std::collections::HashMap;
use std::path::Path;

pub fn run(db: &MetadataDb, env_file: &Path, args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("No command specified. Usage: myvault run -- <command> [args...]");
    }

    let env_path = if env_file.is_absolute() {
        env_file.to_path_buf()
    } else {
        std::env::current_dir()?.join(env_file)
    };

    if !env_path.exists() {
        bail!("env file not found: {}", env_path.display());
    }

    let entries = parse_env_file(&env_path)
        .with_context(|| format!("Failed to parse {}", env_path.display()))?;

    let mut extra: HashMap<String, String> = HashMap::new();
    let mut resolved_count = 0;

    for (key, value) in entries {
        match value {
            EnvValue::Literal(v) => {
                extra.insert(key, v);
            }
            EnvValue::VaultRef(uri) => {
                let vault_path = uri.vault_path();
                let secret = db.get_secret(&vault_path)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Secret '{}' (referenced by {} in {}) not found in vault.\n\
                         Add it with: myvault add {}",
                        vault_path,
                        key,
                        env_path.display(),
                        vault_path
                    )
                })?;

                let value = keychain::retrieve_secret(&secret.keychain_ref)
                    .with_context(|| format!("Failed to retrieve secret '{}'", vault_path))?;

                let ctx = AuditContext::capture();
                write_audit_entry(db, secret.id, AccessKind::Run, &ctx)?;
                db.update_last_used(&vault_path, &chrono::Utc::now().to_rfc3339())?;

                extra.insert(key, value);
                resolved_count += 1;
            }
        }
    }

    tracing::debug!(
        "Resolved {} vault reference(s). Spawning: {:?}",
        resolved_count,
        args
    );

    let cmd = &args[0];
    let cmd_args = &args[1..];
    let status = run_with_env_owned(cmd, cmd_args, extra)?;

    std::process::exit(status.code().unwrap_or(1));
}
