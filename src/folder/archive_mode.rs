use std::fs::File;
use std::path::{Path, PathBuf};

use tar::{Archive, Builder};

use crate::container::format::Header;
use crate::container::writer::write_container;
use crate::crypto::kdf::{self, KEY_LEN, KdfParams};
use crate::crypto::keys;
use crate::crypto::symmetric::decrypt_stream;
use crate::error::AppError;

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn temp_tar_path() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("fcipher-{}-{nanos}.tar.tmp", std::process::id()))
}

pub fn encrypt_folder_archive(
    input_dir: &Path,
    output_path: &Path,
    password: &str,
) -> Result<String, AppError> {
    if !input_dir.is_dir() {
        return Err(AppError::Container(format!(
            "{} is not a directory",
            input_dir.display()
        )));
    }

    let tmp_path = temp_tar_path();
    let _guard = TempFileGuard(tmp_path.clone());
    {
        let tmp_file = File::create(&tmp_path)?;
        let mut builder = Builder::new(tmp_file);
        builder.append_dir_all(".", input_dir)?;
        builder.finish()?;
    }

    let salt = keys::random_salt();
    let nonce_prefix = keys::random_nonce_prefix();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;

    let folder_name = input_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_folder_archive(kdf_params, salt, nonce_prefix, folder_name);

    let tar_input = File::open(&tmp_path)?;
    write_container(output_path, &header, &key, tar_input)?;

    Ok(format!(
        "encrypted folder (archive) -> {}",
        output_path.display()
    ))
}

/// Decrypts the tar payload of a `SymmetricFolderArchive` container into
/// `output_dir`. Called from `container::decrypt_auto` once the header's
/// mode flag has already been read and the key already derived.
pub fn finish_decrypt_archive(
    key: &[u8; KEY_LEN],
    header: &Header,
    stream: &mut impl std::io::Read,
    output_dir: &Path,
) -> Result<String, AppError> {
    let tmp_path = temp_tar_path();
    let _guard = TempFileGuard(tmp_path.clone());
    {
        let tmp_file = File::create(&tmp_path)?;
        decrypt_stream(key, &header.nonce_prefix, stream, tmp_file)?;
    }

    std::fs::create_dir_all(output_dir)?;
    let tar_file = File::open(&tmp_path)?;
    let mut archive = Archive::new(tar_file);
    archive.unpack(output_dir)?;

    Ok(format!(
        "decrypted folder (archive) -> {}",
        output_dir.display()
    ))
}
