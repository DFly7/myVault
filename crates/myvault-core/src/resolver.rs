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
