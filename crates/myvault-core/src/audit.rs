use crate::db::MetadataDb;
use crate::error::Result;
use rusqlite::params;
use std::path::{Path, PathBuf};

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
        let cwd_path = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let cwd = cwd_path.to_string_lossy().to_string();
        let process_cmd = get_process_cmd(pid).unwrap_or_else(|| "myvault".to_string());
        let parent_pid = get_parent_pid(pid);
        let parent_cmd = parent_pid.and_then(get_process_cmd);
        let process_tree = build_process_tree(pid);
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
                   WHERE 1=1"
        .to_string();

    match (vault_path, kind_filter) {
        (Some(_), Some(_)) => {
            sql.push_str(" AND s.vault_path = ?1 AND al.access_kind = ?2");
        }
        (Some(_), None) => {
            sql.push_str(" AND s.vault_path = ?1");
        }
        (None, Some(_)) => {
            sql.push_str(" AND al.access_kind = ?1");
        }
        (None, None) => {}
    }
    sql.push_str(" ORDER BY al.accessed_at DESC LIMIT 200");

    let mut stmt = db.conn.prepare(&sql)?;
    let entries = match (vault_path, kind_filter) {
        (Some(vp), Some(kf)) => stmt.query_map(params![vp, kf], row_to_audit)?,
        (Some(vp), None) => stmt.query_map(params![vp], row_to_audit)?,
        (None, Some(kf)) => stmt.query_map(params![kf], row_to_audit)?,
        (None, None) => stmt.query_map([], row_to_audit)?,
    }
    .filter_map(|r| r.ok())
    .collect();

    Ok(entries)
}

fn row_to_audit(row: &rusqlite::Row) -> rusqlite::Result<AuditLogEntry> {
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
    use crate::db::{MetadataDb, SecretEntry};
    use tempfile::NamedTempFile;

    fn setup() -> (NamedTempFile, MetadataDb) {
        let f = NamedTempFile::new().unwrap();
        let db = MetadataDb::open(f.path()).unwrap();
        db.insert_secret(&SecretEntry {
            id: 0,
            vault_path: "personal/openai/key".to_string(),
            keychain_ref: "ref-1".to_string(),
            display_name: "Test Key".to_string(),
            provider: None,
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
        })
        .unwrap();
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
