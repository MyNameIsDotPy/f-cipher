use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::crypto::hash::{blake3_file, sha256_file};
use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Sha256,
    Blake3,
}

impl HashAlgo {
    pub fn label(self) -> &'static str {
        match self {
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Blake3 => "blake3",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            HashAlgo::Sha256 => HashAlgo::Blake3,
            HashAlgo::Blake3 => HashAlgo::Sha256,
        }
    }

    fn from_label(s: &str) -> Option<Self> {
        match s {
            "sha256" => Some(HashAlgo::Sha256),
            "blake3" => Some(HashAlgo::Blake3),
            _ => None,
        }
    }

    fn hash_file(self, path: &Path) -> Result<[u8; 32], AppError> {
        match self {
            HashAlgo::Sha256 => sha256_file(path),
            HashAlgo::Blake3 => blake3_file(path),
        }
    }
}

pub fn manifest_path_for(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".fcphash");
    PathBuf::from(s)
}

/// Hashes a single file, or every file under a directory, writing a
/// manifest (`<input>.fcphash`) with one `<hex>  <relative_path>` line per
/// file -- the same shape `sha256sum`/`b3sum` use, plus an algorithm header
/// so `verify` doesn't need to be told which hash to recompute.
pub fn compute(input: &Path, algo: HashAlgo) -> Result<String, AppError> {
    let mut entries: Vec<(String, String)> = Vec::new();

    if input.is_dir() {
        for entry in WalkDir::new(input).into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(input)
                .map_err(|e| AppError::Container(e.to_string()))?;
            let hash = algo.hash_file(path)?;
            entries.push((rel.to_string_lossy().into_owned(), hex::encode(hash)));
        }
    } else {
        let name = input
            .file_name()
            .ok_or_else(|| AppError::Container("invalid input path".into()))?
            .to_string_lossy()
            .into_owned();
        let hash = algo.hash_file(input)?;
        entries.push((name, hex::encode(hash)));
    }

    let manifest_path = manifest_path_for(input);
    let mut file = File::create(&manifest_path)?;
    writeln!(file, "# f-cipher hash manifest")?;
    writeln!(file, "# algorithm: {}", algo.label())?;
    for (rel, hex) in &entries {
        writeln!(file, "{hex}  {rel}")?;
    }

    Ok(format!(
        "{} file(s) hashed ({}) -> {}",
        entries.len(),
        algo.label(),
        manifest_path.display()
    ))
}

pub struct VerifyReport {
    pub ok: usize,
    pub mismatched: Vec<String>,
    pub missing: Vec<String>,
}

impl VerifyReport {
    pub fn summary(&self) -> String {
        if self.mismatched.is_empty() && self.missing.is_empty() {
            format!("all {} file(s) verified OK", self.ok)
        } else {
            format!(
                "{} OK, {} mismatched ({:?}), {} missing ({:?})",
                self.ok,
                self.mismatched.len(),
                self.mismatched,
                self.missing.len(),
                self.missing
            )
        }
    }
}

pub fn verify(manifest_path: &Path) -> Result<VerifyReport, AppError> {
    let manifest_str = manifest_path.to_string_lossy();
    let base_dir = PathBuf::from(manifest_str.strip_suffix(".fcphash").ok_or_else(|| {
        AppError::Container("not an f-cipher hash manifest (expected .fcphash suffix)".into())
    })?);

    let file = File::open(manifest_path)?;
    let reader = BufReader::new(file);

    let mut algo: Option<HashAlgo> = None;
    let mut ok = 0;
    let mut mismatched = Vec::new();
    let mut missing = Vec::new();

    for line in reader.lines() {
        let line = line?;
        if let Some(rest) = line.strip_prefix("# algorithm: ") {
            algo = HashAlgo::from_label(rest.trim());
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }

        let Some((hex_part, rel_part)) = line.split_once("  ") else {
            continue;
        };
        let algo =
            algo.ok_or_else(|| AppError::Container("manifest missing algorithm header".into()))?;

        // compute() points base_dir at the original input: a directory
        // when hashing a folder (so relative paths inside need joining),
        // or the single file itself when hashing one file (in which case
        // it's already the target -- joining would double the filename).
        let target = if base_dir.is_dir() {
            base_dir.join(rel_part)
        } else {
            base_dir.clone()
        };
        if !target.exists() {
            missing.push(rel_part.to_string());
            continue;
        }

        let actual = algo.hash_file(&target)?;
        if hex::encode(actual) == hex_part {
            ok += 1;
        } else {
            mismatched.push(rel_part.to_string());
        }
    }

    Ok(VerifyReport {
        ok,
        mismatched,
        missing,
    })
}
