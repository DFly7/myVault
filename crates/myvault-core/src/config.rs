use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| {
            std::env::current_dir().expect("current directory should be available")
        })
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
