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
    if cmd.is_empty() {
        None
    } else {
        Some(format!("{} (PID {})", cmd, ppid))
    }
}
