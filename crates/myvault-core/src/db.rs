use crate::error::Result;
use rusqlite::Connection;
use std::path::Path;

pub struct MetadataDb {
    pub(crate) conn: Connection,
}

impl MetadataDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.conn.execute_batch(crate::schema::SCHEMA)?;
        Ok(db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_open_creates_all_tables() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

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
}
