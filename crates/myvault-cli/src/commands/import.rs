// crates/myvault-cli/src/commands/import.rs
use anyhow::Result;
use chrono::Utc;
use dialoguer::{Confirm, Input, Select};
use myvault_core::{
    db::{MetadataDb, SecretEntry},
    env_file::{parse_env_file, EnvValue},
    keychain,
};
use std::path::Path;
use uuid::Uuid;

pub fn run(db: &MetadataDb, env_file: &Path) -> Result<()> {
    if !env_file.exists() {
        anyhow::bail!("File not found: {}", env_file.display());
    }

    let entries = parse_env_file(env_file)?;
    let plaintext: Vec<_> = entries
        .iter()
        .filter(|(_, v)| matches!(v, EnvValue::Literal(_)))
        .collect();

    if plaintext.is_empty() {
        println!("No plaintext values found in {}.", env_file.display());
        println!("All values are already vault:// references.");
        return Ok(());
    }

    println!(
        "Found {} plaintext value(s) in {}.",
        plaintext.len(),
        env_file.display()
    );
    println!("For each, choose: import into vault, skip, or quit.\n");

    // Collect rewrites: (key, old_value, new_vault_path)
    let mut rewrites: Vec<(String, String, String)> = Vec::new();

    for (key, value) in &plaintext {
        let literal = match value {
            EnvValue::Literal(v) => v,
            _ => unreachable!(),
        };

        // Show truncated value
        let display = if literal.len() > 24 {
            format!("{}...{}", &literal[..8], &literal[literal.len() - 4..])
        } else {
            "*".repeat(literal.len())
        };

        println!("  {} = {}", key, display);

        let choices = vec!["Import into vault", "Skip", "Quit"];
        let choice = Select::new()
            .with_prompt("  Action")
            .items(&choices)
            .default(0)
            .interact()?;

        match choice {
            0 => {
                // Suggest a vault path based on the key name
                let suggested = key_to_vault_path(key);
                let vault_path: String = Input::new()
                    .with_prompt("  Vault path (scope/item/field)")
                    .with_initial_text(&suggested)
                    .interact_text()?;

                if db.get_secret(&vault_path)?.is_some() {
                    println!("  ⚠ '{}' already exists in vault. Skipping.", vault_path);
                    continue;
                }

                let display_name: String = Input::new()
                    .with_prompt("  Display name")
                    .with_initial_text(&vault_path)
                    .interact_text()?;

                let providers = vec![
                    "openai",
                    "anthropic",
                    "stripe",
                    "elevenlabs",
                    "replicate",
                    "supabase",
                    "vercel",
                    "other",
                    "(skip)",
                ];
                let pidx = Select::new()
                    .with_prompt("  Provider")
                    .items(&providers)
                    .default(infer_provider_idx(key, &providers))
                    .interact()?;
                let provider = if providers[pidx] == "(skip)" {
                    None
                } else {
                    Some(providers[pidx].to_string())
                };

                let keychain_ref = Uuid::new_v4().to_string();
                keychain::store_secret(&keychain_ref, literal)?;

                db.insert_secret(&SecretEntry {
                    id: 0,
                    vault_path: vault_path.clone(),
                    keychain_ref,
                    display_name,
                    provider,
                    provider_url: None,
                    account_email: None,
                    environment: None,
                    scopes: None,
                    notes: None,
                    cost_center: None,
                    high_sensitivity: false,
                    redacted_audit: false,
                    created_at: Utc::now().to_rfc3339(),
                    last_used_at: None,
                    last_rotated_at: None,
                    expires_at: None,
                    deprecated: false,
                    deprecated_at: None,
                })?;

                rewrites.push((key.to_string(), literal.to_string(), vault_path));
                println!("  ✓ Stored.\n");
            }
            1 => {
                println!("  Skipped.\n");
            }
            _ => {
                println!("Quitting import.");
                break;
            }
        }
    }

    if rewrites.is_empty() {
        println!("No secrets imported.");
        return Ok(());
    }

    println!("\n{} secret(s) imported.", rewrites.len());

    let rewrite = Confirm::new()
        .with_prompt(&format!(
            "Rewrite {} to replace plaintext values with vault:// references?",
            env_file.display()
        ))
        .default(true)
        .interact()?;

    if rewrite {
        let original = std::fs::read_to_string(env_file)?;
        let mut updated = original.clone();
        for (key, old_val, vault_path) in &rewrites {
            let old_line = format!("{}={}", key, old_val);
            let new_line = format!("{}=vault://{}", key, vault_path);
            updated = updated.replace(&old_line, &new_line);
        }
        std::fs::write(env_file, &updated)?;
        println!(
            "✓ {} updated. Old values replaced with vault:// references.",
            env_file.display()
        );
        println!("  The file is now safe to commit.");
    }

    Ok(())
}

fn key_to_vault_path(key: &str) -> String {
    // OPENAI_API_KEY → personal/openai/api_key
    let lower = key.to_lowercase();
    let known = [
        ("openai", "openai"),
        ("anthropic", "anthropic"),
        ("stripe", "stripe"),
        ("elevenlabs", "elevenlabs"),
        ("replicate", "replicate"),
        ("supabase", "supabase"),
        ("vercel", "vercel"),
    ];
    for (fragment, provider) in known {
        if lower.contains(fragment) {
            let field = lower.replace(fragment, "").trim_matches('_').to_string();
            let field = if field.is_empty() {
                "key".to_string()
            } else {
                field
            };
            return format!("personal/{}/{}", provider, field);
        }
    }
    format!("personal/unknown/{}", lower)
}

fn infer_provider_idx(key: &str, providers: &[&str]) -> usize {
    let lower = key.to_lowercase();
    for (i, p) in providers.iter().enumerate() {
        if lower.contains(p) {
            return i;
        }
    }
    providers.len() - 1 // "(skip)"
}
