# MyVault CLI (Phases 0–4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a fully functional local-first CLI secret manager (phases 0–4) that stores secrets in the OS keychain, resolves `vault://` references in `.env` files, spawns child processes with injected secrets, and logs every access to a local SQLite audit log.

**Architecture:** A Cargo workspace with two crates: `myvault-core` (library: keychain, DB, URI resolver, process spawner, audit) and `myvault` (binary: clap CLI). Secrets live exclusively in the OS keychain identified by a UUID `keychain_ref`; a local SQLite DB stores metadata and audit log only. `myvault run` parses `.env`, resolves `vault://` references, inherits the current env, overlays resolved values, and execs the child.

**Tech Stack:** Rust 2021 edition, `keyring 2` (OS keychain), `rusqlite 0.31` bundled (SQLite), `clap 4` derive (CLI), `dotenvy 0.15` (.env parsing), `dialoguer 0.11` (interactive prompts), `uuid 1` (keychain refs), `chrono 0.4` (timestamps), `thiserror 1` / `anyhow 1` (errors), `tracing 0.1` (logging), `dirs 5` (platform data dir), `arboard 3` (clipboard)

---

## File Structure

```
myVault/
├── Cargo.toml                                  # workspace root
├── crates/
│   ├── myvault-core/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                          # pub re-exports
│   │       ├── error.rs                        # VaultError enum
│   │       ├── config.rs                       # data_dir(), db_path()
│   │       ├── schema.rs                       # SCHEMA const (SQL string)
│   │       ├── db.rs                           # MetadataDb, SecretEntry, CRUD
│   │       ├── keychain.rs                     # store/retrieve/delete wrappers
│   │       ├── resolver.rs                     # VaultUri parser + EnvValue
│   │       ├── env_file.rs                     # parse_env_file, resolve_env_file
│   │       ├── spawner.rs                      # run_with_env(cmd, args, env_map)
│   │       └── audit.rs                        # AuditContext, AuditEntry, write_audit
│   └── myvault-cli/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs                         # Cli + Commands enum, dispatch
│           └── commands/
│               ├── mod.rs
│               ├── status.rs
│               ├── add.rs
│               ├── list.rs
│               ├── get.rs
│               ├── run.rs
│               ├── import.rs
│               └── audit.rs
└── docs/superpowers/plans/2026-05-12-myvault-cli.md
```

---

### Task 1: Workspace Scaffold

**Files:**
- Create: `Cargo.toml`
- Create: `crates/myvault-core/Cargo.toml`
- Create: `crates/myvault-core/src/lib.rs`
- Create: `crates/myvault-cli/Cargo.toml`
- Create: `crates/myvault-cli/src/main.rs`

- [ ] **Step 1: Create root workspace Cargo.toml**

```toml
# Cargo.toml
[workspace]
members = [
    "crates/myvault-core",
    "crates/myvault-cli",
]
resolver = "2"
```

- [ ] **Step 2: Create myvault-core crate**

```toml
# crates/myvault-core/Cargo.toml
[package]
name = "myvault-core"
version = "0.1.0"
edition = "2021"

[dependencies]
keyring = "2"
rusqlite = { version = "0.31", features = ["bundled"] }
uuid = { version = "1", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "1"
dotenvy = "0.15"
tracing = "0.1"
dirs = "5"

[dev-dependencies]
tempfile = "3"
```

```rust
// crates/myvault-core/src/lib.rs
pub mod config;
pub mod db;
pub mod error;
pub mod keychain;
pub mod schema;
pub mod resolver;
pub mod env_file;
pub mod spawner;
pub mod audit;
```

- [ ] **Step 3: Create myvault-cli crate**

```toml
# crates/myvault-cli/Cargo.toml
[package]
name = "myvault"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "myvault"
path = "src/main.rs"

[dependencies]
myvault-core = { path = "../myvault-core" }
clap = { version = "4", features = ["derive"] }
dialoguer = "0.11"
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
arboard = "3"
```

```rust
// crates/myvault-cli/src/main.rs
fn main() {
    println!("myvault");
}
```

- [ ] **Step 4: Verify workspace compiles**

Run: `cargo build`
Expected: compiles with no errors (warnings OK)

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/
git commit -m "feat: init cargo workspace with myvault-core and myvault-cli crates"
```

---

### Task 2: Error Types + Config Path

**Files:**
- Create: `crates/myvault-core/src/error.rs`
- Create: `crates/myvault-core/src/config.rs`

- [ ] **Step 1: Write failing test**

```rust
// crates/myvault-core/src/config.rs (test section at bottom)
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_dir_is_absolute() {
        let dir = data_dir();
        assert!(dir.is_absolute());
    }

    #[test]
    fn test_db_path_ends_with_metadata_db() {
        let path = db_path();
        assert_eq!(path.file_name().unwrap(), "metadata.db");
    }
}
```

Run: `cargo test -p myvault-core config 2>&1 | head -20`
Expected: FAIL — `data_dir` and `db_path` not defined

- [ ] **Step 2: Implement error.rs**

```rust
// crates/myvault-core/src/error.rs
use thiserror::Error;

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("keychain error: {0}")]
    Keychain(#[from] keyring::Error),
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("invalid vault URI: {0}")]
    InvalidUri(String),
    #[error("env file error: {0}")]
    EnvFile(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not determine data directory")]
    NoDataDir,
}

pub type Result<T> = std::result::Result<T, VaultError>;
```

- [ ] **Step 3: Implement config.rs**

```rust
// crates/myvault-core/src/config.rs
use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("myvault")
}

pub fn db_path() -> PathBuf {
    data_dir().join("metadata.db")
}

pub fn ensure_data_dir() -> crate::error::Result<PathBuf> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_dir_is_absolute() {
        let dir = data_dir();
        assert!(dir.is_absolute());
    }

    #[test]
    fn test_db_path_ends_with_metadata_db() {
        let path = db_path();
        assert_eq!(path.file_name().unwrap(), "metadata.db");
    }
}
```

- [ ] **Step 4: Run tests**

Run: `cargo test -p myvault-core config`
Expected: 2 tests PASS

- [ ] **Step 5: Commit**

```bash
git add crates/myvault-core/src/error.rs crates/myvault-core/src/config.rs
git commit -m "feat: add VaultError types and data_dir/db_path config helpers"
```

---

### Task 3: DB Schema + SQLite Connection

**Files:**
- Create: `crates/myvault-core/src/schema.rs`
- Create: `crates/myvault-core/src/db.rs`

- [ ] **Step 1: Write failing test**

```rust
// Add to crates/myvault-core/src/db.rs
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_open_creates_all_tables() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

        let tables: Vec<String> = db.conn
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
```

Run: `cargo test -p myvault-core db 2>&1 | head -20`
Expected: FAIL — `MetadataDb` not defined

- [ ] **Step 2: Implement schema.rs**

```rust
// crates/myvault-core/src/schema.rs
pub const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS secrets (
    id               INTEGER PRIMARY KEY,
    vault_path       TEXT UNIQUE NOT NULL,
    keychain_ref     TEXT NOT NULL,
    display_name     TEXT NOT NULL,
    provider         TEXT,
    provider_url     TEXT,
    account_email    TEXT,
    environment      TEXT,
    scopes           TEXT,
    notes            TEXT,
    cost_center      TEXT,
    high_sensitivity INTEGER NOT NULL DEFAULT 0,
    redacted_audit   INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL,
    last_used_at     TEXT,
    last_rotated_at  TEXT,
    expires_at       TEXT,
    deprecated       INTEGER NOT NULL DEFAULT 0,
    deprecated_at    TEXT
);

CREATE TABLE IF NOT EXISTS tags (
    secret_id INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    tag       TEXT NOT NULL,
    PRIMARY KEY (secret_id, tag)
);

CREATE TABLE IF NOT EXISTS secret_links (
    a_id     INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    b_id     INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    relation TEXT,
    PRIMARY KEY (a_id, b_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY,
    secret_id       INTEGER NOT NULL REFERENCES secrets(id),
    accessed_at     TEXT NOT NULL,
    access_kind     TEXT NOT NULL,
    redacted        INTEGER NOT NULL DEFAULT 0,
    process_pid     INTEGER,
    process_cmd     TEXT,
    parent_cmd      TEXT,
    process_tree    TEXT,
    cwd             TEXT,
    git_repo        TEXT,
    git_branch      TEXT,
    git_commit      TEXT,
    git_dirty       INTEGER,
    tty             TEXT,
    flagged_anomaly INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_secret_time ON audit_log(secret_id, accessed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_kind        ON audit_log(access_kind, accessed_at DESC);
CREATE INDEX IF NOT EXISTS idx_secrets_provider  ON secrets(provider);
CREATE INDEX IF NOT EXISTS idx_tags_tag          ON tags(tag);
";
```

- [ ] **Step 3: Implement db.rs (connection only)**

```rust
// crates/myvault-core/src/db.rs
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

        let tables: Vec<String> = db.conn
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
```

- [ ] **Step 4: Run tests**

Run: `cargo test -p myvault-core db`
Expected: 1 test PASS

- [ ] **Step 5: Commit**

```bash
git add crates/myvault-core/src/schema.rs crates/myvault-core/src/db.rs
git commit -m "feat: add SQLite schema and MetadataDb connection"
```

---

### Task 4: DB CRUD — SecretEntry

**Files:**
- Modify: `crates/myvault-core/src/db.rs`

- [ ] **Step 1: Write failing tests**

Add to the `tests` module in `db.rs`:

```rust
    #[test]
    fn test_insert_and_get_secret() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

        let entry = SecretEntry {
            id: 0,
            vault_path: "personal/openai/prod_key".to_string(),
            keychain_ref: "uuid-1111".to_string(),
            display_name: "OpenAI Prod".to_string(),
            provider: Some("openai".to_string()),
            provider_url: None,
            account_email: None,
            environment: Some("prod".to_string()),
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
        };

        db.insert_secret(&entry).unwrap();
        let got = db.get_secret("personal/openai/prod_key").unwrap().unwrap();
        assert_eq!(got.display_name, "OpenAI Prod");
        assert_eq!(got.provider, Some("openai".to_string()));
    }

    #[test]
    fn test_list_secrets_empty() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();
        let secrets = db.list_secrets(None, None).unwrap();
        assert!(secrets.is_empty());
    }

    #[test]
    fn test_list_secrets_filter_by_provider() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

        for (path, provider) in [
            ("personal/openai/key", "openai"),
            ("personal/anthropic/key", "anthropic"),
        ] {
            db.insert_secret(&SecretEntry {
                id: 0,
                vault_path: path.to_string(),
                keychain_ref: format!("ref-{}", path),
                display_name: path.to_string(),
                provider: Some(provider.to_string()),
                provider_url: None, account_email: None, environment: None,
                scopes: None, notes: None, cost_center: None,
                high_sensitivity: false, redacted_audit: false,
                created_at: "2026-01-01T00:00:00Z".to_string(),
                last_used_at: None, last_rotated_at: None,
                expires_at: None, deprecated: false, deprecated_at: None,
            }).unwrap();
        }

        let openai_only = db.list_secrets(None, Some("openai")).unwrap();
        assert_eq!(openai_only.len(), 1);
        assert_eq!(openai_only[0].vault_path, "personal/openai/key");
    }

    #[test]
    fn test_update_last_used_at() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

        db.insert_secret(&SecretEntry {
            id: 0,
            vault_path: "personal/openai/key".to_string(),
            keychain_ref: "ref-1".to_string(),
            display_name: "Test".to_string(),
            provider: None, provider_url: None, account_email: None,
            environment: None, scopes: None, notes: None, cost_center: None,
            high_sensitivity: false, redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None, last_rotated_at: None,
            expires_at: None, deprecated: false, deprecated_at: None,
        }).unwrap();

        db.update_last_used("personal/openai/key", "2026-05-12T10:00:00Z").unwrap();
        let got = db.get_secret("personal/openai/key").unwrap().unwrap();
        assert_eq!(got.last_used_at, Some("2026-05-12T10:00:00Z".to_string()));
    }

    #[test]
    fn test_delete_secret() {
        let file = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(file.path()).unwrap();

        db.insert_secret(&SecretEntry {
            id: 0,
            vault_path: "personal/openai/key".to_string(),
            keychain_ref: "ref-1".to_string(),
            display_name: "Test".to_string(),
            provider: None, provider_url: None, account_email: None,
            environment: None, scopes: None, notes: None, cost_center: None,
            high_sensitivity: false, redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None, last_rotated_at: None,
            expires_at: None, deprecated: false, deprecated_at: None,
        }).unwrap();

        db.delete_secret("personal/openai/key").unwrap();
        let got = db.get_secret("personal/openai/key").unwrap();
        assert!(got.is_none());
    }
```

Run: `cargo test -p myvault-core db 2>&1 | head -20`
Expected: FAIL — `SecretEntry`, `insert_secret`, `get_secret`, `list_secrets` not defined

- [ ] **Step 2: Implement SecretEntry struct and CRUD in db.rs**

Replace the entire `db.rs` with:

```rust
// crates/myvault-core/src/db.rs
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
                e.vault_path, e.keychain_ref, e.display_name, e.provider, e.provider_url,
                e.account_email, e.environment, e.scopes, e.notes, e.cost_center,
                e.high_sensitivity as i64, e.redacted_audit as i64, e.created_at,
                e.last_used_at, e.last_rotated_at, e.expires_at,
                e.deprecated as i64, e.deprecated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, vault_path: &str) -> Result<Option<SecretEntry>> {
        self.conn.query_row(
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
                       FROM secrets WHERE deprecated = 0".to_string();

        if provider.is_some() { sql.push_str(" AND provider = ?1"); }
        if tag.is_some() {
            sql.push_str(
                " AND id IN (SELECT secret_id FROM tags WHERE tag = ?2)"
            );
        }
        sql.push_str(" ORDER BY vault_path");

        let mut stmt = self.conn.prepare(&sql)?;
        let entries = stmt.query_map(
            rusqlite::params_from_iter([provider, tag].iter().filter_map(|v| *v)),
            row_to_entry,
        )?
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
            provider_url: None, account_email: None, environment: None,
            scopes: None, notes: None, cost_center: None,
            high_sensitivity: false, redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None, last_rotated_at: None,
            expires_at: None, deprecated: false, deprecated_at: None,
        }
    }

    #[test]
    fn test_open_creates_all_tables() {
        let (_f, db) = open_temp();
        let tables: Vec<String> = db.conn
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
        db.insert_secret(&make_entry("personal/openai/prod_key", "uuid-1111", Some("openai"))).unwrap();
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
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", Some("openai"))).unwrap();
        db.insert_secret(&make_entry("personal/anthropic/key", "ref-2", Some("anthropic"))).unwrap();
        let openai_only = db.list_secrets(None, Some("openai")).unwrap();
        assert_eq!(openai_only.len(), 1);
        assert_eq!(openai_only[0].vault_path, "personal/openai/key");
    }

    #[test]
    fn test_update_last_used_at() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", None)).unwrap();
        db.update_last_used("personal/openai/key", "2026-05-12T10:00:00Z").unwrap();
        let got = db.get_secret("personal/openai/key").unwrap().unwrap();
        assert_eq!(got.last_used_at, Some("2026-05-12T10:00:00Z".to_string()));
    }

    #[test]
    fn test_delete_secret() {
        let (_f, db) = open_temp();
        db.insert_secret(&make_entry("personal/openai/key", "ref-1", None)).unwrap();
        db.delete_secret("personal/openai/key").unwrap();
        assert!(db.get_secret("personal/openai/key").unwrap().is_none());
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p myvault-core db`
Expected: 6 tests PASS

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-core/src/db.rs
git commit -m "feat: add SecretEntry struct and CRUD operations on metadata DB"
```

---

### Task 5: Keychain Abstraction

**Files:**
- Create: `crates/myvault-core/src/keychain.rs`

- [ ] **Step 1: Write failing test**

```rust
// crates/myvault-core/src/keychain.rs (tests section)
#[cfg(test)]
mod tests {
    use super::*;

    // Run with: cargo test -p myvault-core keychain -- --ignored
    #[test]
    #[ignore = "requires OS keychain — run locally, not in CI"]
    fn test_store_retrieve_delete() {
        let ref_id = "myvault-test-spike-abc123";
        store_secret(ref_id, "my-test-value-xyz").unwrap();
        let val = retrieve_secret(ref_id).unwrap();
        assert_eq!(val, "my-test-value-xyz");
        delete_secret(ref_id).unwrap();
        // After deletion, retrieve should fail
        assert!(retrieve_secret(ref_id).is_err());
    }
}
```

Run: `cargo test -p myvault-core keychain 2>&1 | head -10`
Expected: FAIL — `store_secret` not defined

- [ ] **Step 2: Implement keychain.rs**

```rust
// crates/myvault-core/src/keychain.rs
use crate::error::{Result, VaultError};
use keyring::Entry;

const SERVICE: &str = "myvault";

pub fn store_secret(keychain_ref: &str, value: &str) -> Result<()> {
    Entry::new(SERVICE, keychain_ref)
        .map_err(VaultError::Keychain)?
        .set_password(value)
        .map_err(VaultError::Keychain)
}

pub fn retrieve_secret(keychain_ref: &str) -> Result<String> {
    Entry::new(SERVICE, keychain_ref)
        .map_err(VaultError::Keychain)?
        .get_password()
        .map_err(VaultError::Keychain)
}

pub fn delete_secret(keychain_ref: &str) -> Result<()> {
    Entry::new(SERVICE, keychain_ref)
        .map_err(VaultError::Keychain)?
        .delete_password()
        .map_err(VaultError::Keychain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires OS keychain — run locally, not in CI"]
    fn test_store_retrieve_delete() {
        let ref_id = "myvault-test-spike-abc123";
        store_secret(ref_id, "my-test-value-xyz").unwrap();
        let val = retrieve_secret(ref_id).unwrap();
        assert_eq!(val, "my-test-value-xyz");
        delete_secret(ref_id).unwrap();
        assert!(retrieve_secret(ref_id).is_err());
    }
}
```

- [ ] **Step 3: Verify compilation**

Run: `cargo build -p myvault-core`
Expected: compiles with no errors

- [ ] **Step 4: Run keychain spike manually**

Run: `cargo test -p myvault-core keychain -- --ignored`
Expected: PASS (Touch ID or password prompt may appear on macOS)

- [ ] **Step 5: Commit**

```bash
git add crates/myvault-core/src/keychain.rs
git commit -m "feat: add keychain store/retrieve/delete wrappers via keyring crate"
```

---

### Task 6: vault:// URI Parser

**Files:**
- Create: `crates/myvault-core/src/resolver.rs`

- [ ] **Step 1: Write failing tests**

```rust
// crates/myvault-core/src/resolver.rs
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vault_uri_full() {
        let uri: VaultUri = "vault://personal/openai/prod_key".parse().unwrap();
        assert_eq!(uri.scheme, UriScheme::Vault);
        assert_eq!(uri.scope, "personal");
        assert_eq!(uri.item, "openai");
        assert_eq!(uri.field, "prod_key");
    }

    #[test]
    fn test_parse_vault_uri_default_field() {
        let uri: VaultUri = "vault://personal/openai".parse().unwrap();
        assert_eq!(uri.field, "value");
    }

    #[test]
    fn test_parse_op_uri() {
        let uri: VaultUri = "op://work/stripe/secret_key".parse().unwrap();
        assert_eq!(uri.scheme, UriScheme::Op);
        assert_eq!(uri.scope, "work");
        assert_eq!(uri.item, "stripe");
        assert_eq!(uri.field, "secret_key");
    }

    #[test]
    fn test_vault_path_roundtrip() {
        let uri: VaultUri = "vault://personal/openai/prod_key".parse().unwrap();
        assert_eq!(uri.vault_path(), "personal/openai/prod_key");
    }

    #[test]
    fn test_invalid_uri_rejected() {
        assert!("https://example.com".parse::<VaultUri>().is_err());
        assert!("vault://".parse::<VaultUri>().is_err());
    }

    #[test]
    fn test_is_vault_ref() {
        assert!(is_vault_ref("vault://personal/openai/key"));
        assert!(is_vault_ref("op://work/stripe/key"));
        assert!(!is_vault_ref("sk-actual-value-here"));
        assert!(!is_vault_ref("https://example.com"));
    }
}
```

Run: `cargo test -p myvault-core resolver 2>&1 | head -10`
Expected: FAIL — `VaultUri`, `UriScheme`, `is_vault_ref` not defined

- [ ] **Step 2: Implement resolver.rs**

```rust
// crates/myvault-core/src/resolver.rs
use crate::error::VaultError;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq)]
pub enum UriScheme {
    Vault,
    Op,
}

#[derive(Debug, Clone)]
pub struct VaultUri {
    pub scheme: UriScheme,
    pub scope: String,
    pub item: String,
    pub field: String,
}

impl VaultUri {
    pub fn vault_path(&self) -> String {
        format!("{}/{}/{}", self.scope, self.item, self.field)
    }
}

impl FromStr for VaultUri {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (scheme, rest) = if let Some(r) = s.strip_prefix("vault://") {
            (UriScheme::Vault, r)
        } else if let Some(r) = s.strip_prefix("op://") {
            (UriScheme::Op, r)
        } else {
            return Err(VaultError::InvalidUri(s.to_string()));
        };

        let parts: Vec<&str> = rest.splitn(3, '/').collect();
        match parts.as_slice() {
            [scope, item, field] if !scope.is_empty() && !item.is_empty() && !field.is_empty() => {
                Ok(VaultUri {
                    scheme,
                    scope: scope.to_string(),
                    item: item.to_string(),
                    field: field.to_string(),
                })
            }
            [scope, item] if !scope.is_empty() && !item.is_empty() => Ok(VaultUri {
                scheme,
                scope: scope.to_string(),
                item: item.to_string(),
                field: "value".to_string(),
            }),
            _ => Err(VaultError::InvalidUri(s.to_string())),
        }
    }
}

pub fn is_vault_ref(s: &str) -> bool {
    s.starts_with("vault://") || s.starts_with("op://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vault_uri_full() {
        let uri: VaultUri = "vault://personal/openai/prod_key".parse().unwrap();
        assert_eq!(uri.scheme, UriScheme::Vault);
        assert_eq!(uri.scope, "personal");
        assert_eq!(uri.item, "openai");
        assert_eq!(uri.field, "prod_key");
    }

    #[test]
    fn test_parse_vault_uri_default_field() {
        let uri: VaultUri = "vault://personal/openai".parse().unwrap();
        assert_eq!(uri.field, "value");
    }

    #[test]
    fn test_parse_op_uri() {
        let uri: VaultUri = "op://work/stripe/secret_key".parse().unwrap();
        assert_eq!(uri.scheme, UriScheme::Op);
        assert_eq!(uri.scope, "work");
        assert_eq!(uri.item, "stripe");
        assert_eq!(uri.field, "secret_key");
    }

    #[test]
    fn test_vault_path_roundtrip() {
        let uri: VaultUri = "vault://personal/openai/prod_key".parse().unwrap();
        assert_eq!(uri.vault_path(), "personal/openai/prod_key");
    }

    #[test]
    fn test_invalid_uri_rejected() {
        assert!("https://example.com".parse::<VaultUri>().is_err());
        assert!("vault://".parse::<VaultUri>().is_err());
    }

    #[test]
    fn test_is_vault_ref() {
        assert!(is_vault_ref("vault://personal/openai/key"));
        assert!(is_vault_ref("op://work/stripe/key"));
        assert!(!is_vault_ref("sk-actual-value-here"));
        assert!(!is_vault_ref("https://example.com"));
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p myvault-core resolver`
Expected: 6 tests PASS

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-core/src/resolver.rs
git commit -m "feat: add vault:// and op:// URI parser with default field fallback"
```

---

### Task 7: .env File Parser

**Files:**
- Create: `crates/myvault-core/src/env_file.rs`

- [ ] **Step 1: Write failing tests**

```rust
// crates/myvault-core/src/env_file.rs
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_env(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f
    }

    #[test]
    fn test_parse_literal_values() {
        let f = write_env("PORT=3000\nDEBUG=true\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(matches!(&entries[0], (k, EnvValue::Literal(v)) if k == "PORT" && v == "3000"));
        assert!(matches!(&entries[1], (k, EnvValue::Literal(v)) if k == "DEBUG" && v == "true"));
    }

    #[test]
    fn test_parse_vault_ref() {
        let f = write_env("OPENAI_API_KEY=vault://personal/openai/prod_key\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(matches!(&entries[0].1, EnvValue::VaultRef(_)));
        if let EnvValue::VaultRef(uri) = &entries[0].1 {
            assert_eq!(uri.vault_path(), "personal/openai/prod_key");
        }
    }

    #[test]
    fn test_parse_op_ref() {
        let f = write_env("STRIPE_KEY=op://work/stripe/secret\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert!(matches!(&entries[0].1, EnvValue::VaultRef(_)));
    }

    #[test]
    fn test_parse_mixed_file() {
        let f = write_env("PORT=3000\nOPENAI_API_KEY=vault://personal/openai/key\nNODE_ENV=production\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[0].1, EnvValue::Literal(_)));
        assert!(matches!(&entries[1].1, EnvValue::VaultRef(_)));
        assert!(matches!(&entries[2].1, EnvValue::Literal(_)));
    }

    #[test]
    fn test_vault_refs_only() {
        let f = write_env("PORT=3000\nOPENAI_API_KEY=vault://personal/openai/key\n");
        let refs = vault_refs_only(f.path()).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].0, "OPENAI_API_KEY");
    }
}
```

Run: `cargo test -p myvault-core env_file 2>&1 | head -10`
Expected: FAIL — `parse_env_file`, `EnvValue`, `vault_refs_only` not defined

- [ ] **Step 2: Implement env_file.rs**

```rust
// crates/myvault-core/src/env_file.rs
use crate::error::{Result, VaultError};
use crate::resolver::{is_vault_ref, VaultUri};
use std::path::Path;

#[derive(Debug, Clone)]
pub enum EnvValue {
    Literal(String),
    VaultRef(VaultUri),
}

pub fn parse_env_file(path: &Path) -> Result<Vec<(String, EnvValue)>> {
    let file = std::fs::File::open(path)?;
    let mut entries = Vec::new();

    for item in dotenvy::from_read_iter(file) {
        let (key, value) = item.map_err(|e| VaultError::EnvFile(e.to_string()))?;
        if is_vault_ref(&value) {
            let uri: VaultUri = value.parse()?;
            entries.push((key, EnvValue::VaultRef(uri)));
        } else {
            entries.push((key, EnvValue::Literal(value)));
        }
    }

    Ok(entries)
}

/// Returns only entries that are vault:// or op:// references.
pub fn vault_refs_only(path: &Path) -> Result<Vec<(String, VaultUri)>> {
    parse_env_file(path)?
        .into_iter()
        .filter_map(|(k, v)| match v {
            EnvValue::VaultRef(uri) => Some(Ok((k, uri))),
            EnvValue::Literal(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_env(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f
    }

    #[test]
    fn test_parse_literal_values() {
        let f = write_env("PORT=3000\nDEBUG=true\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(matches!(&entries[0], (k, EnvValue::Literal(v)) if k == "PORT" && v == "3000"));
        assert!(matches!(&entries[1], (k, EnvValue::Literal(v)) if k == "DEBUG" && v == "true"));
    }

    #[test]
    fn test_parse_vault_ref() {
        let f = write_env("OPENAI_API_KEY=vault://personal/openai/prod_key\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(matches!(&entries[0].1, EnvValue::VaultRef(_)));
        if let EnvValue::VaultRef(uri) = &entries[0].1 {
            assert_eq!(uri.vault_path(), "personal/openai/prod_key");
        }
    }

    #[test]
    fn test_parse_op_ref() {
        let f = write_env("STRIPE_KEY=op://work/stripe/secret\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert!(matches!(&entries[0].1, EnvValue::VaultRef(_)));
    }

    #[test]
    fn test_parse_mixed_file() {
        let f = write_env("PORT=3000\nOPENAI_API_KEY=vault://personal/openai/key\nNODE_ENV=production\n");
        let entries = parse_env_file(f.path()).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[0].1, EnvValue::Literal(_)));
        assert!(matches!(&entries[1].1, EnvValue::VaultRef(_)));
        assert!(matches!(&entries[2].1, EnvValue::Literal(_)));
    }

    #[test]
    fn test_vault_refs_only() {
        let f = write_env("PORT=3000\nOPENAI_API_KEY=vault://personal/openai/key\n");
        let refs = vault_refs_only(f.path()).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].0, "OPENAI_API_KEY");
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p myvault-core env_file`
Expected: 5 tests PASS

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-core/src/env_file.rs
git commit -m "feat: add .env file parser returning typed EnvValue (Literal | VaultRef)"
```

---

### Task 8: Process Spawner

**Files:**
- Create: `crates/myvault-core/src/spawner.rs`

- [ ] **Step 1: Write failing test**

```rust
// crates/myvault-core/src/spawner.rs
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_injected_env_visible_in_child() {
        let mut extra = HashMap::new();
        extra.insert("MYVAULT_TEST_INJECTED".to_string(), "hello-from-vault".to_string());

        let status = run_with_env(
            "sh",
            &["-c", "test \"$MYVAULT_TEST_INJECTED\" = \"hello-from-vault\""],
            extra,
        )
        .unwrap();

        assert!(status.success());
    }

    #[test]
    fn test_vault_ref_not_passed_raw_to_child() {
        let mut extra = HashMap::new();
        extra.insert("API_KEY".to_string(), "real-secret-value".to_string());

        // The child should see the resolved value, not vault://...
        let status = run_with_env(
            "sh",
            &["-c", "test \"$API_KEY\" = \"real-secret-value\""],
            extra,
        )
        .unwrap();

        assert!(status.success());
    }
}
```

Run: `cargo test -p myvault-core spawner 2>&1 | head -10`
Expected: FAIL — `run_with_env` not defined

- [ ] **Step 2: Implement spawner.rs**

```rust
// crates/myvault-core/src/spawner.rs
use crate::error::Result;
use std::collections::HashMap;
use std::process::{Command, ExitStatus};

/// Spawn `cmd args` inheriting the current environment, then overlaying `extra`.
/// `extra` typically contains resolved secret values replacing vault:// refs.
pub fn run_with_env(
    cmd: &str,
    args: &[&str],
    extra: HashMap<String, String>,
) -> Result<ExitStatus> {
    let status = Command::new(cmd)
        .args(args)
        .envs(extra)
        .status()?;
    Ok(status)
}

/// Same as run_with_env but accepts owned String args (for CLI use).
pub fn run_with_env_owned(
    cmd: &str,
    args: &[String],
    extra: HashMap<String, String>,
) -> Result<ExitStatus> {
    let status = Command::new(cmd)
        .args(args)
        .envs(extra)
        .status()?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_injected_env_visible_in_child() {
        let mut extra = HashMap::new();
        extra.insert("MYVAULT_TEST_INJECTED".to_string(), "hello-from-vault".to_string());

        let status = run_with_env(
            "sh",
            &["-c", "test \"$MYVAULT_TEST_INJECTED\" = \"hello-from-vault\""],
            extra,
        )
        .unwrap();

        assert!(status.success());
    }

    #[test]
    fn test_vault_ref_not_passed_raw_to_child() {
        let mut extra = HashMap::new();
        extra.insert("API_KEY".to_string(), "real-secret-value".to_string());

        let status = run_with_env(
            "sh",
            &["-c", "test \"$API_KEY\" = \"real-secret-value\""],
            extra,
        )
        .unwrap();

        assert!(status.success());
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p myvault-core spawner`
Expected: 2 tests PASS

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-core/src/spawner.rs
git commit -m "feat: add process spawner that overlays resolved secrets onto inherited env"
```

---

### Task 9: Audit Context Capture + Log Writer

**Files:**
- Create: `crates/myvault-core/src/audit.rs`

- [ ] **Step 1: Write failing tests**

```rust
// crates/myvault-core/src/audit.rs
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;
    use crate::db::MetadataDb;
    use crate::db::SecretEntry;

    fn setup() -> (NamedTempFile, MetadataDb) {
        let f = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(f.path()).unwrap();
        db.insert_secret(&SecretEntry {
            id: 0,
            vault_path: "personal/openai/key".to_string(),
            keychain_ref: "ref-1".to_string(),
            display_name: "Test Key".to_string(),
            provider: None, provider_url: None, account_email: None,
            environment: None, scopes: None, notes: None, cost_center: None,
            high_sensitivity: false, redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None, last_rotated_at: None,
            expires_at: None, deprecated: false, deprecated_at: None,
        }).unwrap();
        (f, db)
    }

    #[test]
    fn test_capture_context_has_pid() {
        let ctx = AuditContext::capture();
        assert!(ctx.process_pid > 0);
    }

    #[test]
    fn test_capture_context_has_cwd() {
        let ctx = AuditContext::capture();
        assert!(!ctx.cwd.is_empty());
    }

    #[test]
    fn test_write_audit_entry_stored() {
        let (_f, db) = setup();

        let secret = db.get_secret("personal/openai/key").unwrap().unwrap();
        let ctx = AuditContext::capture();

        write_audit_entry(&db, secret.id, AccessKind::Run, &ctx).unwrap();

        let entries = query_audit_log(&db, Some("personal/openai/key"), None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].access_kind, "run");
        assert!(entries[0].process_pid.unwrap_or(0) > 0);
    }

    #[test]
    fn test_query_audit_log_by_secret() {
        let (_f, db) = setup();
        let secret = db.get_secret("personal/openai/key").unwrap().unwrap();
        let ctx = AuditContext::capture();

        write_audit_entry(&db, secret.id, AccessKind::Get, &ctx).unwrap();
        write_audit_entry(&db, secret.id, AccessKind::Run, &ctx).unwrap();

        let all = query_audit_log(&db, None, None).unwrap();
        assert_eq!(all.len(), 2);

        let get_only = query_audit_log(&db, None, Some("get")).unwrap();
        assert_eq!(get_only.len(), 1);
    }
}
```

Run: `cargo test -p myvault-core audit 2>&1 | head -10`
Expected: FAIL — `AuditContext`, `AccessKind`, `write_audit_entry`, `query_audit_log` not defined

- [ ] **Step 2: Implement audit.rs**

```rust
// crates/myvault-core/src/audit.rs
use crate::db::MetadataDb;
use crate::error::Result;
use rusqlite::params;
use std::path::Path;

#[derive(Debug, Clone)]
pub enum AccessKind {
    Run,
    Get,
    GuiReveal,
    Rotate,
}

impl AccessKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessKind::Run => "run",
            AccessKind::Get => "get",
            AccessKind::GuiReveal => "gui_reveal",
            AccessKind::Rotate => "rotate",
        }
    }
}

#[derive(Debug)]
pub struct AuditContext {
    pub process_pid: u32,
    pub process_cmd: String,
    pub parent_cmd: Option<String>,
    pub process_tree: Vec<String>,
    pub cwd: String,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub tty: Option<String>,
}

impl AuditContext {
    pub fn capture() -> Self {
        let pid = std::process::id();
        let cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let process_cmd = get_process_cmd(pid).unwrap_or_else(|| "myvault".to_string());
        let parent_pid = get_parent_pid(pid);
        let parent_cmd = parent_pid.and_then(get_process_cmd);
        let process_tree = build_process_tree(pid);
        let cwd_path = std::env::current_dir().unwrap_or_default();
        let git = get_git_context(&cwd_path);

        AuditContext {
            process_pid: pid,
            process_cmd,
            parent_cmd,
            process_tree,
            cwd,
            git_repo: git.0,
            git_branch: git.1,
            git_commit: git.2,
            git_dirty: git.3,
            tty: get_tty(),
        }
    }
}

#[derive(Debug)]
pub struct AuditLogEntry {
    pub id: i64,
    pub secret_id: i64,
    pub accessed_at: String,
    pub access_kind: String,
    pub process_pid: Option<i64>,
    pub process_cmd: Option<String>,
    pub cwd: Option<String>,
    pub flagged_anomaly: bool,
}

pub fn write_audit_entry(
    db: &MetadataDb,
    secret_id: i64,
    kind: AccessKind,
    ctx: &AuditContext,
) -> Result<()> {
    let now = chrono::Utc::now().to_rfc3339();
    let tree_json = serde_json::to_string(&ctx.process_tree).unwrap_or_default();
    db.conn.execute(
        "INSERT INTO audit_log (
            secret_id, accessed_at, access_kind, redacted,
            process_pid, process_cmd, parent_cmd, process_tree,
            cwd, git_repo, git_branch, git_commit, git_dirty, tty, flagged_anomaly
        ) VALUES (?1,?2,?3,0,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0)",
        params![
            secret_id,
            now,
            kind.as_str(),
            ctx.process_pid as i64,
            ctx.process_cmd,
            ctx.parent_cmd,
            tree_json,
            ctx.cwd,
            ctx.git_repo,
            ctx.git_branch,
            ctx.git_commit,
            ctx.git_dirty.map(|b| b as i64),
            ctx.tty,
        ],
    )?;
    Ok(())
}

pub fn query_audit_log(
    db: &MetadataDb,
    vault_path: Option<&str>,
    kind_filter: Option<&str>,
) -> Result<Vec<AuditLogEntry>> {
    let mut sql = "SELECT al.id, al.secret_id, al.accessed_at, al.access_kind,
                          al.process_pid, al.process_cmd, al.cwd, al.flagged_anomaly
                   FROM audit_log al
                   JOIN secrets s ON s.id = al.secret_id
                   WHERE 1=1".to_string();

    if vault_path.is_some() { sql.push_str(" AND s.vault_path = ?1"); }
    if kind_filter.is_some() { sql.push_str(" AND al.access_kind = ?2"); }
    sql.push_str(" ORDER BY al.accessed_at DESC LIMIT 200");

    let mut stmt = db.conn.prepare(&sql)?;
    let entries = stmt.query_map(
        rusqlite::params_from_iter([vault_path, kind_filter].iter().filter_map(|v| *v)),
        |row| {
            Ok(AuditLogEntry {
                id: row.get(0)?,
                secret_id: row.get(1)?,
                accessed_at: row.get(2)?,
                access_kind: row.get(3)?,
                process_pid: row.get(4)?,
                process_cmd: row.get(5)?,
                cwd: row.get(6)?,
                flagged_anomaly: row.get::<_, i64>(7)? != 0,
            })
        },
    )?
    .filter_map(|r| r.ok())
    .collect();

    Ok(entries)
}

fn get_process_cmd(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn get_parent_pid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                return rest.trim().parse().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "ppid="])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }
}

fn build_process_tree(pid: u32) -> Vec<String> {
    let mut tree = Vec::new();
    let mut cur = pid;
    for _ in 0..8 {
        if let Some(cmd) = get_process_cmd(cur) {
            tree.push(cmd);
        }
        match get_parent_pid(cur) {
            Some(ppid) if ppid != cur && ppid > 1 => cur = ppid,
            _ => break,
        }
    }
    tree
}

fn get_tty() -> Option<String> {
    std::env::var("SSH_TTY")
        .or_else(|_| std::env::var("TERM"))
        .ok()
}

fn get_git_context(cwd: &Path) -> (Option<String>, Option<String>, Option<String>, Option<bool>) {
    let git = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        }
    };

    let repo = git(&["rev-parse", "--show-toplevel"]);
    let branch = git(&["rev-parse", "--abbrev-ref", "HEAD"]);
    let commit = git(&["rev-parse", "--short", "HEAD"]);
    let dirty = git(&["status", "--porcelain"]).map(|s| !s.is_empty());

    (repo, branch, commit, dirty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;
    use crate::db::{MetadataDb, SecretEntry};

    fn setup() -> (NamedTempFile, MetadataDb) {
        let f = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(f.path()).unwrap();
        db.insert_secret(&SecretEntry {
            id: 0,
            vault_path: "personal/openai/key".to_string(),
            keychain_ref: "ref-1".to_string(),
            display_name: "Test Key".to_string(),
            provider: None, provider_url: None, account_email: None,
            environment: None, scopes: None, notes: None, cost_center: None,
            high_sensitivity: false, redacted_audit: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None, last_rotated_at: None,
            expires_at: None, deprecated: false, deprecated_at: None,
        }).unwrap();
        (f, db)
    }

    #[test]
    fn test_capture_context_has_pid() {
        let ctx = AuditContext::capture();
        assert!(ctx.process_pid > 0);
    }

    #[test]
    fn test_capture_context_has_cwd() {
        let ctx = AuditContext::capture();
        assert!(!ctx.cwd.is_empty());
    }

    #[test]
    fn test_write_audit_entry_stored() {
        let (_f, db) = setup();
        let secret = db.get_secret("personal/openai/key").unwrap().unwrap();
        let ctx = AuditContext::capture();
        write_audit_entry(&db, secret.id, AccessKind::Run, &ctx).unwrap();
        let entries = query_audit_log(&db, Some("personal/openai/key"), None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].access_kind, "run");
        assert!(entries[0].process_pid.unwrap_or(0) > 0);
    }

    #[test]
    fn test_query_audit_log_by_kind() {
        let (_f, db) = setup();
        let secret = db.get_secret("personal/openai/key").unwrap().unwrap();
        let ctx = AuditContext::capture();
        write_audit_entry(&db, secret.id, AccessKind::Get, &ctx).unwrap();
        write_audit_entry(&db, secret.id, AccessKind::Run, &ctx).unwrap();
        let get_only = query_audit_log(&db, None, Some("get")).unwrap();
        assert_eq!(get_only.len(), 1);
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p myvault-core audit`
Expected: 4 tests PASS

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-core/src/audit.rs
git commit -m "feat: add audit context capture (pid, cwd, git, process tree) and log writer"
```

---

### Task 10: CLI Scaffold + `myvault status`

**Files:**
- Create: `crates/myvault-cli/src/commands/mod.rs`
- Create: `crates/myvault-cli/src/commands/status.rs`
- Modify: `crates/myvault-cli/src/main.rs`

- [ ] **Step 1: Implement CLI scaffold in main.rs**

```rust
// crates/myvault-cli/src/main.rs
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
        #[arg(long)] tag: Option<String>,
        #[arg(long)] provider: Option<String>,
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
        #[arg(long)] secret: Option<String>,
        #[arg(long)] kind: Option<String>,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("myvault=info".parse()?),
        )
        .init();

    myvault_core::config::ensure_data_dir()?;
    let db_path = myvault_core::config::db_path();
    let db = myvault_core::db::MetadataDb::open(&db_path)?;

    let cli = Cli::parse();
    match cli.command {
        Commands::Status => commands::status::run(&db)?,
        Commands::Add { vault_path } => commands::add::run(&db, &vault_path)?,
        Commands::List { tag, provider } => commands::list::run(&db, tag.as_deref(), provider.as_deref())?,
        Commands::Get { vault_path, copy } => commands::get::run(&db, &vault_path, copy)?,
        Commands::Run { env_file, args } | Commands::Exec { env_file, args } => {
            commands::run::run(&db, &env_file, &args)?
        }
        Commands::Import { env_file } => commands::import::run(&db, &env_file)?,
        Commands::Audit { secret, kind } => commands::audit::run(&db, secret.as_deref(), kind.as_deref())?,
    }

    Ok(())
}
```

- [ ] **Step 2: Create commands/mod.rs**

```rust
// crates/myvault-cli/src/commands/mod.rs
pub mod add;
pub mod audit;
pub mod get;
pub mod import;
pub mod list;
pub mod run;
pub mod status;
```

- [ ] **Step 3: Implement status.rs**

```rust
// crates/myvault-cli/src/commands/status.rs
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
```

- [ ] **Step 4: Create stub files for other commands** (so the project compiles)

```rust
// crates/myvault-cli/src/commands/add.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
pub fn run(_db: &MetadataDb, _vault_path: &str) -> Result<()> { todo!() }
```

```rust
// crates/myvault-cli/src/commands/list.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
pub fn run(_db: &MetadataDb, _tag: Option<&str>, _provider: Option<&str>) -> Result<()> { todo!() }
```

```rust
// crates/myvault-cli/src/commands/get.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
pub fn run(_db: &MetadataDb, _vault_path: &str, _copy: bool) -> Result<()> { todo!() }
```

```rust
// crates/myvault-cli/src/commands/run.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
use std::path::Path;
pub fn run(_db: &MetadataDb, _env_file: &Path, _args: &[String]) -> Result<()> { todo!() }
```

```rust
// crates/myvault-cli/src/commands/import.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
use std::path::Path;
pub fn run(_db: &MetadataDb, _env_file: &Path) -> Result<()> { todo!() }
```

```rust
// crates/myvault-cli/src/commands/audit.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;
pub fn run(_db: &MetadataDb, _secret: Option<&str>, _kind: Option<&str>) -> Result<()> { todo!() }
```

- [ ] **Step 5: Verify build and smoke-test status**

Run: `cargo build`
Expected: compiles with no errors

Run: `cargo run -- status`
Expected:
```
myvault status
  secrets:     0
  never used:  0
  deprecated:  0
  db:          /Users/<you>/Library/Application Support/myvault/metadata.db
```

- [ ] **Step 6: Commit**

```bash
git add crates/myvault-cli/src/
git commit -m "feat: add CLI scaffold with clap, dispatch to command modules, implement status"
```

---

### Task 11: `myvault add`

**Files:**
- Modify: `crates/myvault-cli/src/commands/add.rs`

- [ ] **Step 1: Implement add.rs**

No unit test for interactive add (dialoguer requires a TTY). Integration test is manual smoke test below.

```rust
// crates/myvault-cli/src/commands/add.rs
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
```

- [ ] **Step 2: Smoke test manually**

Run: `cargo run -- add personal/openai/test-key`
Expected: interactive prompts appear; after completing, `cargo run -- status` shows `secrets: 1`

- [ ] **Step 3: Commit**

```bash
git add crates/myvault-cli/src/commands/add.rs
git commit -m "feat: implement myvault add with interactive prompts and keychain storage"
```

---

### Task 12: `myvault list`

**Files:**
- Modify: `crates/myvault-cli/src/commands/list.rs`

- [ ] **Step 1: Implement list.rs**

```rust
// crates/myvault-cli/src/commands/list.rs
use anyhow::Result;
use myvault_core::db::MetadataDb;

pub fn run(db: &MetadataDb, tag: Option<&str>, provider: Option<&str>) -> Result<()> {
    let secrets = db.list_secrets(tag, provider)?;

    if secrets.is_empty() {
        println!("No secrets found.");
        println!("Add one with: myvault add <scope>/<item>/<field>");
        return Ok(());
    }

    println!("{:<45} {:<12} {:<10} {:<25}", "VAULT PATH", "PROVIDER", "ENV", "DISPLAY NAME");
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
```

- [ ] **Step 2: Smoke test**

Run: `cargo run -- list`
Expected: table output showing any secrets added in Task 11

Run: `cargo run -- list --provider openai`
Expected: only OpenAI secrets shown (or "No secrets found." if none)

- [ ] **Step 3: Commit**

```bash
git add crates/myvault-cli/src/commands/list.rs
git commit -m "feat: implement myvault list with optional provider/tag filters"
```

---

### Task 13: `myvault get`

**Files:**
- Modify: `crates/myvault-cli/src/commands/get.rs`

- [ ] **Step 1: Implement get.rs**

```rust
// crates/myvault-cli/src/commands/get.rs
use anyhow::{bail, Result};
use dialoguer::Confirm;
use myvault_core::{
    audit::{AccessKind, AuditContext, write_audit_entry},
    db::MetadataDb,
    keychain,
};
use std::io::IsTerminal;

pub fn run(db: &MetadataDb, vault_path: &str, copy: bool) -> Result<()> {
    let secret = db.get_secret(vault_path)?
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' not found.", vault_path))?;

    // Refuse non-interactive invocations (prevents silent scripted exfil)
    if !std::io::stdin().is_terminal() {
        bail!(
            "myvault get requires an interactive terminal.\n\
             For scripted use, use 'myvault run --' to inject secrets into a child process."
        );
    }

    let pid = std::process::id();
    let parent_info = get_parent_info();

    println!();
    println!("  MyVault: reveal secret?");
    println!("  Secret:      {}", vault_path);
    println!("  Requested by: myvault (PID {})", pid);
    if let Some(ref p) = parent_info {
        println!("  Parent:       {}", p);
    }
    println!();

    let confirmed = Confirm::new()
        .with_prompt("  Approve?")
        .default(false)
        .interact()?;

    if !confirmed {
        bail!("Denied.");
    }

    let value = keychain::retrieve_secret(&secret.keychain_ref)?;

    let ctx = AuditContext::capture();
    write_audit_entry(db, secret.id, AccessKind::Get, &ctx)?;
    db.update_last_used(vault_path, &chrono::Utc::now().to_rfc3339())?;

    if copy {
        #[cfg(not(target_os = "linux"))]
        {
            let mut board = arboard::Clipboard::new()?;
            board.set_text(&value)?;
            println!("Copied to clipboard. Will clear in 30 seconds.");
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(30));
                if let Ok(mut b) = arboard::Clipboard::new() {
                    let _ = b.set_text("");
                }
            });
            // Give the background thread a moment to register before main exits
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        #[cfg(target_os = "linux")]
        {
            println!("{}", value);
            eprintln!("(--copy not supported on this Linux clipboard backend; printed instead)");
        }
    } else {
        println!("{}", value);
    }

    Ok(())
}

fn get_parent_info() -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &std::process::id().to_string(), "-o", "ppid="])
        .output()
        .ok()?;
    let ppid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    let out2 = std::process::Command::new("ps")
        .args(["-p", &ppid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    let cmd = String::from_utf8_lossy(&out2.stdout).trim().to_string();
    if cmd.is_empty() { None } else { Some(format!("{} (PID {})", cmd, ppid)) }
}
```

- [ ] **Step 2: Smoke test**

Run: `cargo run -- get personal/openai/test-key`
Expected: confirmation prompt appears showing PID info; after confirming, value prints to stdout

Run: `cargo run -- get personal/openai/test-key --copy`
Expected: "Copied to clipboard. Will clear in 30 seconds."

- [ ] **Step 3: Commit**

```bash
git add crates/myvault-cli/src/commands/get.rs
git commit -m "feat: implement myvault get with TTY confirmation, audit log, and clipboard support"
```

---

### Task 14: `myvault run`

**Files:**
- Modify: `crates/myvault-cli/src/commands/run.rs`

- [ ] **Step 1: Implement run.rs**

```rust
// crates/myvault-cli/src/commands/run.rs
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
                        vault_path, key, env_path.display(), vault_path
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

    tracing::debug!("Resolved {} vault reference(s). Spawning: {:?}", resolved_count, args);

    let cmd = &args[0];
    let cmd_args = &args[1..];
    let status = run_with_env_owned(cmd, cmd_args, extra)?;

    std::process::exit(status.code().unwrap_or(1));
}
```

- [ ] **Step 2: Smoke test**

Create a test `.env` file:
```bash
echo "PORT=9999\nOPENAI_API_KEY=vault://personal/openai/test-key" > /tmp/test.env
```

Run: `cargo run -- run --env-file /tmp/test.env -- sh -c 'echo PORT=$PORT OPENAI_API_KEY=$OPENAI_API_KEY'`
Expected: `PORT=9999 OPENAI_API_KEY=<the actual secret value>`

- [ ] **Step 3: Commit**

```bash
git add crates/myvault-cli/src/commands/run.rs
git commit -m "feat: implement myvault run — resolves vault:// refs from .env and spawns child with injected env"
```

---

### Task 15: `myvault import`

**Files:**
- Modify: `crates/myvault-cli/src/commands/import.rs`

- [ ] **Step 1: Implement import.rs**

```rust
// crates/myvault-cli/src/commands/import.rs
use anyhow::Result;
use chrono::Utc;
use dialoguer::{Confirm, Input, Select};
use myvault_core::{
    db::{MetadataDb, SecretEntry},
    env_file::{parse_env_file, EnvValue},
    keychain,
    resolver::is_vault_ref,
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

    println!("Found {} plaintext value(s) in {}.", plaintext.len(), env_file.display());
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

                let providers = vec!["openai", "anthropic", "stripe", "elevenlabs", "replicate", "supabase", "vercel", "other", "(skip)"];
                let pidx = Select::new()
                    .with_prompt("  Provider")
                    .items(&providers)
                    .default(infer_provider_idx(key, &providers))
                    .interact()?;
                let provider = if providers[pidx] == "(skip)" { None } else { Some(providers[pidx].to_string()) };

                let keychain_ref = Uuid::new_v4().to_string();
                keychain::store_secret(&keychain_ref, literal)?;

                db.insert_secret(&SecretEntry {
                    id: 0,
                    vault_path: vault_path.clone(),
                    keychain_ref,
                    display_name,
                    provider,
                    provider_url: None, account_email: None, environment: None,
                    scopes: None, notes: None, cost_center: None,
                    high_sensitivity: false, redacted_audit: false,
                    created_at: Utc::now().to_rfc3339(),
                    last_used_at: None, last_rotated_at: None,
                    expires_at: None, deprecated: false, deprecated_at: None,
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
        println!("✓ {} updated. Old values replaced with vault:// references.", env_file.display());
        println!("  The file is now safe to commit.");
    }

    Ok(())
}

fn key_to_vault_path(key: &str) -> String {
    // OPENAI_API_KEY → personal/openai/api_key
    let lower = key.to_lowercase();
    let known = [
        ("openai", "openai"), ("anthropic", "anthropic"), ("stripe", "stripe"),
        ("elevenlabs", "elevenlabs"), ("replicate", "replicate"),
        ("supabase", "supabase"), ("vercel", "vercel"),
    ];
    for (fragment, provider) in known {
        if lower.contains(fragment) {
            let field = lower.replace(fragment, "").trim_matches('_').to_string();
            let field = if field.is_empty() { "key".to_string() } else { field };
            return format!("personal/{}/{}", provider, field);
        }
    }
    format!("personal/unknown/{}", lower)
}

fn infer_provider_idx(key: &str, providers: &[&str]) -> usize {
    let lower = key.to_lowercase();
    for (i, p) in providers.iter().enumerate() {
        if lower.contains(p) { return i; }
    }
    providers.len() - 1 // "(skip)"
}
```

- [ ] **Step 2: Smoke test**

```bash
echo "OPENAI_API_KEY=sk-test1234\nSTRIPE_SECRET=sk_test_abcd\nPORT=3000" > /tmp/import-test.env
cargo run -- import /tmp/import-test.env
```
Expected: interactive prompts for OPENAI_API_KEY and STRIPE_SECRET (PORT is a literal non-secret and will appear too); after import, `/tmp/import-test.env` contains `vault://` references for imported keys.

- [ ] **Step 3: Commit**

```bash
git add crates/myvault-cli/src/commands/import.rs
git commit -m "feat: implement myvault import — interactive .env migration to vault:// references"
```

---

### Task 16: `myvault audit`

**Files:**
- Modify: `crates/myvault-cli/src/commands/audit.rs`

- [ ] **Step 1: Implement audit.rs**

```rust
// crates/myvault-cli/src/commands/audit.rs
use anyhow::Result;
use myvault_core::{audit::query_audit_log, db::MetadataDb};

pub fn run(db: &MetadataDb, secret: Option<&str>, kind: Option<&str>) -> Result<()> {
    let entries = query_audit_log(db, secret, kind)?;

    if entries.is_empty() {
        println!("No audit log entries found.");
        return Ok(());
    }

    println!("{:<32} {:<10} {:<35} {:<25}", "ACCESSED AT", "KIND", "VAULT PATH", "COMMAND");
    println!("{}", "-".repeat(105));

    // We need vault_path from the join — re-query with path
    for e in &entries {
        // Fetch vault_path for display
        let vault_path = db.conn
            .query_row(
                "SELECT vault_path FROM secrets WHERE id = ?1",
                rusqlite::params![e.secret_id],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_else(|_| format!("<id:{}>", e.secret_id));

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
```

- [ ] **Step 2: Smoke test**

Run: `cargo run -- audit`
Expected: table of all audit entries (populated after running `get` and `run` in previous tasks)

Run: `cargo run -- audit --kind get`
Expected: only `get` entries shown

Run: `cargo run -- audit --secret personal/openai/test-key`
Expected: only entries for that secret shown

- [ ] **Step 3: Final full build and test run**

Run: `cargo test -p myvault-core`
Expected: all unit tests PASS (keychain test skipped unless `--ignored`)

Run: `cargo build --release`
Expected: release binary at `target/release/myvault`

Run: `target/release/myvault status`
Expected: status output with correct secret count

- [ ] **Step 4: Commit**

```bash
git add crates/myvault-cli/src/commands/audit.rs
git commit -m "feat: implement myvault audit — query and display audit log with kind/secret filters"
```

---

## Self-Review

**Spec coverage check:**

| PRD requirement | Task |
|---|---|
| OS keychain store/retrieve | Task 5 |
| SQLite metadata DB (all tables from PRD §9) | Tasks 3–4 |
| `vault://` + `op://` URI parsing | Task 6 |
| `.env` parsing with vault ref detection | Task 7 |
| `myvault add` interactive | Task 11 |
| `myvault list` with filters | Task 12 |
| `myvault get` always-prompts, shows caller, audit-flagged | Task 13 |
| `myvault run` — resolve .env and spawn child | Task 14 |
| `myvault import` — interactive .env migration | Task 15 |
| `myvault status` | Task 10 |
| Audit log: pid, cmd, parent, tree, cwd, git context | Task 9 |
| `myvault audit` query | Task 16 |
| `access_kind` column (run/get/gui_reveal/rotate) | Task 9 |
| `high_sensitivity` + `redacted_audit` schema fields | Task 3 |

**Out of scope for this plan (separate plans):**
- `myvault rm`, `myvault set`, `myvault mark --high-sensitivity`, `myvault rotate`, `myvault doctor`
- Shell hooks (`myvault hook zsh`, `myvault allow`)
- Tauri GUI
- Distribution / packaging

**Placeholder scan:** None found. All steps contain actual code.

**Type consistency:** `SecretEntry` defined in Task 4 and used consistently in Tasks 11–15. `AuditContext` / `write_audit_entry` / `AccessKind` defined in Task 9, used in Tasks 13–14. `MetadataDb` threaded through all CLI commands. `parse_env_file` → `EnvValue` used in Tasks 14–15.
