// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fs::File;
use std::io;
use std::path::Path;

/// Write to a private sibling file, sync it, and atomically replace `path`.
/// If the write fails before replacement, the previous file stays intact.
/// On Unix, a directory sync error means the replacement occurred but its
/// durability could not be confirmed.
pub fn replace_private_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    write_private_file(path, true, write)
}

/// Install a synced file without overwriting an existing destination.
pub fn create_private_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    write_private_file(path, false, write)
}

fn write_private_file(
    path: &Path,
    replace: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(unix)]
    let directory = File::open(parent)?;

    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    write(temporary.as_file_mut())?;
    temporary.as_file().sync_all()?;
    if replace {
        temporary.persist(path)?;
    } else {
        temporary.persist_noclobber(path)?;
    }
    #[cfg(unix)]
    directory.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    #[test]
    fn failed_write_keeps_previous_file() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("profile-state");
        replace_private_file(&path, |file| file.write_all(b"old data"))?;

        let error = replace_private_file(&path, |file| {
            file.write_all(b"incomplete replacement")?;
            Err(io::Error::other("interrupted write"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "interrupted write");
        assert_eq!(fs::read(&path)?, b"old data");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);

        replace_private_file(&path, |file| file.write_all(b"new data"))?;
        assert_eq!(fs::read(&path)?, b"new data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }
        Ok(())
    }
}
