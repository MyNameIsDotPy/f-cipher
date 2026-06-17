use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use rand_core::{OsRng, RngCore};

use crate::error::AppError;

/// Overwrites a file's content with random bytes before deleting it.
///
/// This is NOT a guarantee of unrecoverable deletion: SSD wear-leveling
/// and copy-on-write filesystems (btrfs, zfs, and similar) can retain old
/// data blocks elsewhere on the device regardless of what gets written to
/// the file's current location. Treat this as raising the bar against
/// casual recovery on a plain filesystem over a spinning disk, not as a
/// forensic guarantee.
pub fn shred_file(path: &Path) -> Result<String, AppError> {
    let metadata = std::fs::metadata(path)?;
    let len = metadata.len();

    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(0))?;

        let mut buf = [0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buf.len() as u64) as usize;
            OsRng.fill_bytes(&mut buf[..chunk]);
            file.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }

    std::fs::remove_file(path)?;
    Ok(format!(
        "overwrote and deleted {} ({len} bytes)",
        path.display()
    ))
}
