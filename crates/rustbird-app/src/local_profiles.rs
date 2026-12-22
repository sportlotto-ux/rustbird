// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use rustbird_core::create_private_file;
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct Manifest {
    name: String,
    encrypted: bool,
}

pub struct LocalProfile {
    pub name: String,
    pub encrypted: bool,
    pub path: PathBuf,
}

/// Put the registry beside the old profile and never inside its Maildir.
pub fn companion_path(path: &Path, suffix: &str) -> PathBuf {
    let Some(name) = path.file_name() else {
        return path.join(suffix);
    };
    let mut name = name.to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Keep the selected profile exclusive until its GUI process has exited.
pub fn lock_session(path: &Path) -> io::Result<fs::File> {
    let lock = companion_path(path, ".session.lock");
    match create_private_file(&lock, |_| Ok(())) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let file = fs::File::options().read(true).write(true).open(lock)?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

/// Persist only the display name and encryption choice. The client creates
/// its data separately, after password confirmation for an encrypted profile.
pub fn create(root: &Path, name: &str, encrypted: bool) -> io::Result<LocalProfile> {
    let name = name.trim();
    let key = directory_name(name)?;
    let mut directories = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directories.mode(0o700);
    }
    directories.recursive(true).create(root)?;
    let path = root.join(&key);
    match fs::symlink_metadata(&path) {
        Ok(_) => return Err(duplicate()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let manifest = Manifest {
        name: name.into(),
        encrypted,
    };
    let bytes = serde_json::to_vec(&manifest)?;
    create_private_file(&root.join(format!("{key}.json")), |file| {
        file.write_all(&bytes)
    })
    .map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            duplicate()
        } else {
            error
        }
    })?;
    Ok(to_profile(path, manifest))
}

pub fn list(root: &Path) -> io::Result<Vec<LocalProfile>> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut profiles = Vec::new();
    for entry in entries {
        let entry = entry?;
        let entry_path = entry.path();
        if !entry.file_type()?.is_file()
            || !entry.file_name().to_string_lossy().starts_with("profile-")
            || entry_path.extension().and_then(|ext| ext.to_str()) != Some("json")
        {
            continue;
        }
        let file = fs::File::open(&entry_path)?;
        let manifest: Manifest = serde_json::from_reader(file)?;
        profiles.push(to_profile(entry_path.with_extension(""), manifest));
    }
    profiles.sort_by(|first, second| first.name.cmp(&second.name));
    Ok(profiles)
}

fn to_profile(path: PathBuf, manifest: Manifest) -> LocalProfile {
    LocalProfile {
        name: manifest.name,
        encrypted: manifest.encrypted,
        path,
    }
}

fn duplicate() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "A profile with this name already exists",
    )
}

fn directory_name(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 120
        || !name.chars().any(char::is_alphanumeric)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Use a profile name with letters, numbers, spaces, hyphens or underscores",
        ));
    }
    Ok(format!("profile-{}", name.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_profiles_keep_their_encryption_choice() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let registry = temp.path().join("profiles");
        assert!(list(&registry)?.is_empty());
        let personal = create(&registry, "Личный", true)?;
        let work = create(&registry, "Work", false)?;
        assert!(create(&registry, "work", true).is_err());
        assert!(create(&registry, "../Family", true).is_err());
        assert_ne!(personal.path, work.path);
        assert!(!personal.path.exists());
        assert!(!work.path.exists());
        let profiles = list(&registry)?;
        assert_eq!(profiles.len(), 2);
        assert!(profiles
            .iter()
            .any(|p| p.path == personal.path && p.encrypted));
        assert!(profiles.iter().any(|p| p.path == work.path && !p.encrypted));
        let session = lock_session(&personal.path)?;
        assert!(lock_session(&personal.path).is_err());
        assert!(lock_session(&work.path).is_ok());
        drop(session);
        assert!(lock_session(&personal.path).is_ok());
        Ok(())
    }
}
