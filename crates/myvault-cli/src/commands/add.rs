use anyhow::{bail, Result};
use chrono::Utc;
use dialoguer::{Input, Password, Select};
use myvault_core::{
    db::{MetadataDb, SecretEntry},
    keychain,
    resolver::VaultUri,
};
use uuid::Uuid;

pub fn run(db: &MetadataDb, vault_path: &str) -> Result<()> {
    // Validate vault_path format
    let _: VaultUri = format!("vault://{}", vault_path)
        .parse()
        .map_err(|_| anyhow::anyhow!(
            "Invalid vault path '{}'. Expected format: scope/item/field (e.g. personal/openai/prod_key)",
            vault_path
        ))?;

    if db.get_secret(vault_path)?.is_some() {
        bail!("Secret '{}' already exists. Use 'myvault set {}' to update it.", vault_path, vault_path);
    }

    println!("Adding secret: {}", vault_path);

    let secret_value: String = Password::new()
        .with_prompt("Secret value")
        .with_confirmation("Confirm value", "Values do not match")
        .interact()?;

    let display_name: String = Input::new()
        .with_prompt("Display name")
        .with_initial_text(vault_path)
        .interact_text()?;

    let providers = vec!["openai", "anthropic", "stripe", "elevenlabs", "replicate", "supabase", "vercel", "other", "(skip)"];
    let provider_idx = Select::new()
        .with_prompt("Provider")
        .items(&providers)
        .default(providers.len() - 1)
        .interact()?;
    let provider = if providers[provider_idx] == "(skip)" {
        None
    } else {
        Some(providers[provider_idx].to_string())
    };

    let envs = vec!["dev", "staging", "prod", "(skip)"];
    let env_idx = Select::new()
        .with_prompt("Environment")
        .items(&envs)
        .default(envs.len() - 1)
        .interact()?;
    let environment = if envs[env_idx] == "(skip)" {
        None
    } else {
        Some(envs[env_idx].to_string())
    };

    let keychain_ref = Uuid::new_v4().to_string();
    keychain::store_secret(&keychain_ref, &secret_value)?;

    db.insert_secret(&SecretEntry {
        id: 0,
        vault_path: vault_path.to_string(),
        keychain_ref,
        display_name,
        provider,
        provider_url: None,
        account_email: None,
        environment,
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

    println!("✓ Secret '{}' stored in OS keychain.", vault_path);
    Ok(())
}
