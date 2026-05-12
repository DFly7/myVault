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
    let entries = parse_env_file(path)?;
    let mut out = Vec::new();
    for (k, v) in entries {
        if let EnvValue::VaultRef(uri) = v {
            out.push((k, uri));
        }
    }
    Ok(out)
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
