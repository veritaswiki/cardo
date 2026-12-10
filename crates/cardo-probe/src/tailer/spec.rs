use anyhow::{Result, bail};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFileSpec {
    pub service: String,
    pub path: PathBuf,
}

impl LogFileSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty --log-file entry");
        }
        if let Some((raw_svc, raw_path)) = trimmed.split_once(':') {
            let svc = raw_svc.trim();
            let path_str = raw_path.trim();
            if !svc.is_empty() && !svc.contains('/') && !path_str.is_empty() {
                return Ok(Self {
                    service: svc.to_string(),
                    path: PathBuf::from(path_str),
                });
            }
        }
        let path = PathBuf::from(trimmed);
        let service = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string();
        Ok(Self { service, path })
    }
}
