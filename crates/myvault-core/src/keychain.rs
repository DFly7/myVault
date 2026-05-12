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
