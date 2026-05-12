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
