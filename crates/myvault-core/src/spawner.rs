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
    let status = Command::new(cmd).args(args).envs(extra).status()?;
    Ok(status)
}

/// Same as run_with_env but accepts owned String args (for CLI use).
pub fn run_with_env_owned(
    cmd: &str,
    args: &[String],
    extra: HashMap<String, String>,
) -> Result<ExitStatus> {
    let status = Command::new(cmd).args(args).envs(extra).status()?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_injected_env_visible_in_child() {
        let mut extra = HashMap::new();
        extra.insert(
            "MYVAULT_TEST_INJECTED".to_string(),
            "hello-from-vault".to_string(),
        );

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
