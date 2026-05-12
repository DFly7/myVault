use crate::error::Result;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct MetadataDb {
    pub(crate) conn: Connection,
}

#[derive(Debug, Clone)]
pub struct SecretEntry {
    pub id: i64,
    pub vault_path: String,
    pub keychain_ref: String,
    pub display_name: String,
    pub provider: Option<String>,
    pub provider_url: Option<String>,
    pub account_email: Option<String>,
    pub environment: Option<String>,
    pub scopes: Option<String>,
    pub notes: Option<String>,
    pub cost_center: Option<String>,
    pub high_sensitivity: bool,
    pub redacted_audit: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub last_rotated_at: Option<String>,
    pub expires_at: Option<String>,
    pub deprecated: bool,
    pub deprecated_at: Option<String>,
}

impl MetadataDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.conn.execute_batch(crate::schema::SCHEMA)?;
        Ok(db)
    }

    pub fn insert_secret(&self, e: &SecretEntry) -> Result<()> {
        self.conn.execute(
            "INSERT INTO secrets (
                vault_path, keychain_ref, display_name, provider, provider_url,
                account_email, environment, scopes, notes, cost_center,
                high_sensitivity, redacted_audit, created_at, last_used_at,
                last_rotated_at, expires_at, deprecated, deprecated_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                e.vault_path,
                e.keychain_ref,
                e.display_name,
                e.provider,
                e.provider_url,
                e.account_email,
                e.environment,
                e.scopes,
                e.notes,
                e.cost_center,
                e.high_sensitivity as i64,
                e.redacted_audit as i64,
                e.created_at,
                e.last_used_at,
                e.last_rotated_at,
                e.expires_at,
                e.deprecated as i64,
                e.deprecated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, vault_path: &str) -> Result<Option<SecretEntry>> {
        self.conn
            .query_row(
                "SELECT id, vault_path, keychain_ref, display_name, provider, provider_url,
                    account_email, environment, scopes, notes, cost_center,
                    high_sensitivity, redacted_audit, created_at, last_used_at,
                    last_rotated_at, expires_at, deprecated, deprecated_at
             FROM secrets WHERE vault_path = ?1 AND deprecated = 0",
                params![vault_path],
                row_to_entry,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_secrets(&self, tag: Option<&str>, provider: Option<&str>) -> Result<Vec<SecretEntry>> {
        let mut sql = "SELECT id, vault_path, keychain_ref, display_name, provider, provider_url,
                              account_email, environment, scopes, notes, cost_center,
                              high_sensitivity, redacted_audit, created_at, last_used_at,
                              last_rotated_at, expires_at, deprecated, deprecated_at
                       FROM secrets WHERE deprecated = 0"
            .to_string();

        match (provider, tag) {
            (Some(_), Some(_)) => {
                sql.push_str(" AND provider = ?1 AND id IN (SELECT secret_id FROM tags WHERE tag = ?2)");
            }
            (Some(_), None) => {
                sql.push_str(" AND provider = ?1");
            }
            (None, Some(_)) => {
                sql.push_str(" AND id IN (SELECT secret_id FROM tags WHERE tag = ?1)");
            }
            (None, None) => {}
        }
        sql.push_str(" ORDER BY vault_path");

        let mut stmt = self.conn.prepare(&sql)?;
        let entries = match (provider, tag) {
            (Some(p), Some(t)) => stmt.query_map(params![p, t], row_to_entry)?,
            (Some(p), None) => stmt.query_map(params![p], row_to_entry)?,
            (None, Some(t)) => stmt.query_map(params![t], row_to_entry)?,
            (None, None) => stmt.query_map([], row_to_entry)?,
        }
        .filter_map(|r| r.ok())
        .collect();
        Ok(entries)
    }

    pub fn update_last_used(&self, vault_path: &str, ts: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE secrets SET last_used_at = ?1 WHERE vault_path = ?2",
            params![ts, vault_path],
        )?;
        Ok(())
    }

    pub fn delete_secret(&self, vault_path: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM secrets WHERE vault_path = ?1",
            params![vault_path],
        )?;
        Ok(())
    }

    pub fn vault_path_for_secret_id(&self, id: i64) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT vault_path FROM secrets WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }
}

fn row_to_entry(row: &rusqlite::Row) -> rusqlite::Result<SecretEntry> {
    Ok(SecretEntry {
        id: row.get(0)?,
        vault_path: row.get(1)?,
        keychain_ref: row.get(2)?,
        display_name: row.get(3)?,
        provider: row.get(4)?,
        provider_url: row.get(5)?,
        account_email: row.get(6)?,
        environment: row.get(7)?,
        scopes: row.get(8)?,
        notes: row.get(9)?,
        cost_center: row.get(10)?,
        high_sensitivity: row.get::<_, i64>(11)? != 0,
        redacted_audit: row.get::<_, i64>(12)? != 0,
        created_at: row.get(13)?,
        last_used_at: row.get(14)?,
        last_rotated_at: row.get(15)?,
        expires_at: row.get(16)?,
        deprecated: row.get::<_, i64>(17)? != 0,
        deprecated_at: row.get(18)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn open_temp() -> (NamedTempFile, MetadataDb) {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();
        (file, db)
    }

    fn make_entry(vault_path: &str, keychain_ref: &str, provider: Option<&str>) -> SecretEntry {
        SecretEntry {
            id: 0,
            vault_path: vault_path.to_string(),
            keychain_ref: keychain_ref.to_string(),
            display_name: vault_path.to_string(),
            provider: provider.map(str::to_string),
            provider_url: None,
            account_email: None,
            environment: None,
            scopes: None,
            notes: None,
            cost_center: None,
            high_sensitivity: false,
            redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None,
            last_rotated_at: None,
            expires_at: None,
            deprecated: false,
            deprecated_at: None,
        }
    }

    #[test]
    fn test_open_creates_all_tables() {
        let (_f, db) = open_temp();
        let tables: Vec<String> = db
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();

        assert!(tables.contains(&"secrets".to_string()));
        assert!(tables.contains(&"tags".to_string()));
        assert!(tables.contains(&"audit_log".to_string()));
        assert!(tables.contains(&"secret_links".to_string()));
    }

    #[test]
    fn test_insert_and_get_secret() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry(
            "personal/openai/prod_key",
            "uuid-1111",
            Some("openai"),
        ))
        .unwrap();
        let got = db.get_secret("personal/openai/prod_key").unwrap().unwrap();
        assert_eq!(got.display_name, "personal/openai/prod_key");
        assert_eq!(got.provider, Some("openai".to_string()));
    }

    #[test]
    fn test_list_secrets_empty() {
        let (_f, db) = open_temp();
        assert!(db.list_secrets(None, None).unwrap().is_empty());
    }

    #[test]
    fn test_list_secrets_filter_by_provider() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", Some("openai")))
            .unwrap();
        db.insert_secret(&make_entry(
            "personal/anthropic/key",
            "ref-2",
            Some("anthropic"),
        ))
        .unwrap();
        let openai_only = db.list_secrets(None, Some("openai")).unwrap();
        assert_eq!(openai_only.len(), 1);
        assert_eq!(openai_only[0].vault_path, "personal/openai/key");
    }

    #[test]
    fn test_update_last_used_at() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", None))
            .unwrap();
        db.update_last_used("personal/openai/key", "2026-05-12T10:00:00Z")
            .unwrap();
        let got = db.get_secret("personal/openai/key").unwrap().unwrap();
        assert_eq!(
            got.last_used_at,
            Some("2026-05-12T10:00:00Z".to_string())
        );
    }

    #[test]
    fn test_delete_secret() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", None))
            .unwrap();
        db.delete_secret("personal/openai/key").unwrap();
        assert!(db.get_secret("personal/openai/key").unwrap().is_none());
    }
}
