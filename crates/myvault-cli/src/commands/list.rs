use anyhow::Result;
use myvault_core::db::MetadataDb;

pub fn run(db: &MetadataDb, tag: Option<&str>, provider: Option<&str>) -> Result<()> {
    let secrets = db.list_secrets(tag, provider)?;

    if secrets.is_empty() {
        println!("No secrets found.");
        println!("Add one with: myvault add <scope>/<item>/<field>");
        return Ok(());
    }

    println!(
        "{:<45} {:<12} {:<10} {:<25}",
        "VAULT PATH", "PROVIDER", "ENV", "DISPLAY NAME"
    );
    println!("{}", "-".repeat(95));

    for s in &secrets {
        println!(
            "{:<45} {:<12} {:<10} {:<25}",
            s.vault_path,
            s.provider.as_deref().unwrap_or("-"),
            s.environment.as_deref().unwrap_or("-"),
            s.display_name,
        );
    }

    println!("\n{} secret(s)", secrets.len());
    Ok(())
}
