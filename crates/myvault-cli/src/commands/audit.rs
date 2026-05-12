use anyhow::Result;
use myvault_core::{audit::query_audit_log, db::MetadataDb};

pub fn run(db: &MetadataDb, secret: Option<&str>, kind: Option<&str>) -> Result<()> {
    let entries = query_audit_log(db, secret, kind)?;

    if entries.is_empty() {
        println!("No audit log entries found.");
        return Ok(());
    }

    println!(
        "{:<32} {:<10} {:<35} {:<25}",
        "ACCESSED AT", "KIND", "VAULT PATH", "COMMAND"
    );
    println!("{}", "-".repeat(105));

    for e in &entries {
        let vault_path = db
            .vault_path_for_secret_id(e.secret_id)?
            .unwrap_or_else(|| format!("<id:{}>", e.secret_id));

        println!(
            "{:<32} {:<10} {:<35} {:<25}",
            e.accessed_at,
            e.access_kind,
            vault_path,
            e.process_cmd.as_deref().unwrap_or("-"),
        );
    }

    println!("\n{} entry/entries", entries.len());
    Ok(())
}
