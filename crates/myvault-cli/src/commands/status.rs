use anyhow::Result;
use myvault_core::db::MetadataDb;

pub fn run(db: &MetadataDb) -> Result<()> {
    let secrets = db.list_secrets(None, None)?;
    let total = secrets.len();
    let deprecated = secrets.iter().filter(|s| s.deprecated).count();
    let never_used = secrets.iter().filter(|s| s.last_used_at.is_none()).count();

    println!("myvault status");
    println!("  secrets:     {}", total);
    println!("  never used:  {}", never_used);
    println!("  deprecated:  {}", deprecated);
    println!("  db:          {}", myvault_core::config::db_path().display());

    Ok(())
}
