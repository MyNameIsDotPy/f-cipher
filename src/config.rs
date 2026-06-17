use std::path::PathBuf;

use directories::ProjectDirs;

use crate::error::AppError;

pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub trust_dir: PathBuf,
}

impl Paths {
    pub fn discover() -> Result<Self, AppError> {
        let dirs =
            ProjectDirs::from("dev", "f-cipher", "f-cipher").ok_or(AppError::NoProjectDirs)?;
        let config_dir = dirs.config_dir().to_path_buf();
        let data_dir = dirs.data_dir().to_path_buf();
        let keys_dir = data_dir.join("keys");
        let trust_dir = data_dir.join("trust");

        std::fs::create_dir_all(&config_dir)?;
        std::fs::create_dir_all(&keys_dir)?;
        std::fs::create_dir_all(&trust_dir)?;

        Ok(Self {
            config_dir,
            data_dir,
            keys_dir,
            trust_dir,
        })
    }
}
