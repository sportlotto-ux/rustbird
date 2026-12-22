// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Password-protected profile key. No profile data is written by this module.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::atomic_file::create_private_file;

// Version 1 fixes the key derivation costs and the envelope layout. A new
// suite or cost requires a new version, never a silent change to these values.
const MAGIC: &[u8] = b"RBKEY\x01";
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_PREFIX_LEN: usize = MAGIC.len() + SALT_LEN;
const HEADER_LEN: usize = HEADER_PREFIX_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;

/// An unlocked profile key. Keep it only as long as the profile is unlocked.
pub struct ProfileKey(Zeroizing<[u8; KEY_LEN]>);

impl ProfileKey {
    /// Create a new key file. An existing key file is never overwritten.
    pub fn create(path: &Path, password: &[u8]) -> io::Result<Self> {
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Empty profile password",
            ));
        }

        let mut prefix = [0; HEADER_PREFIX_LEN];
        prefix[..MAGIC.len()].copy_from_slice(MAGIC);
        random(&mut prefix[MAGIC.len()..])?;
        let wrapping_key = derive_key(password, &prefix[MAGIC.len()..])?;

        let mut key = Zeroizing::new([0; KEY_LEN]);
        random(&mut key[..])?;
        let envelope = wrapping_key.seal(&prefix, &key[..])?;
        create_private_file(path, |file| {
            file.write_all(&prefix)?;
            file.write_all(&envelope)
        })?;
        Ok(Self(key))
    }

    /// Open an existing versioned key file. Failure never creates a new key.
    pub fn open(path: &Path, password: &[u8]) -> io::Result<Self> {
        let mut header = [0; HEADER_LEN];
        let mut file = File::open(path)?;
        file.read_exact(&mut header)?;
        if !header.starts_with(MAGIC) || file.read(&mut [0; 1])? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported or damaged Rustbird profile key file",
            ));
        }

        let (prefix, envelope) = header.split_at(HEADER_PREFIX_LEN);
        let wrapping_key = derive_key(password, &prefix[MAGIC.len()..])?;
        let plaintext = wrapping_key.open_record(prefix, envelope).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Incorrect profile password or damaged key file",
            )
        })?;
        let mut key = Zeroizing::new([0; KEY_LEN]);
        key.copy_from_slice(&plaintext);
        Ok(Self(key))
    }

    /// Encrypt a record with a fresh nonce. The caller supplies a stable record
    /// identity as `context` to prevent swaps between different records.
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        random(&mut nonce)?;
        let mut record = Zeroizing::new(Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN));
        record.extend_from_slice(&nonce);
        record.extend_from_slice(plaintext);
        let tag = XChaCha20Poly1305::new((&*self.0).into())
            .encrypt_in_place_detached((&nonce).into(), context, &mut record[NONCE_LEN..])
            .map_err(|_| io::Error::other("Could not encrypt Rustbird profile record"))?;
        record.extend_from_slice(&tag);
        Ok(std::mem::take(&mut *record))
    }

    /// Authenticate the record and its context before returning any plaintext.
    pub fn open_record(&self, context: &[u8], record: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if record.len() < NONCE_LEN + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Incomplete profile record",
            ));
        }
        let (nonce, rest) = record.split_at(NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        XChaCha20Poly1305::new((&*self.0).into())
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                context,
                &mut plaintext,
                Tag::from_slice(tag),
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Profile record authentication failed",
                )
            })?;
        Ok(plaintext)
    }
}

fn derive_key(password: &[u8], salt: &[u8]) -> io::Result<ProfileKey> {
    let params = Params::new(64 * 1024, 3, 1, Some(KEY_LEN))
        .map_err(|error| io::Error::other(error.to_string()))?;
    let blocks = params.block_count();
    let mut memory = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(blocks).map_err(io::Error::other)?;
    memory.resize(blocks, Block::default());

    let mut key = Zeroizing::new([0; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, &mut key[..], &mut memory[..])
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(ProfileKey(key))
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn key_file_backup_unlocks_existing_records() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("profile.key");
        let backup = dir.path().join("backup.key");
        let password = b"test profile passphrase";
        let key = ProfileKey::create(&path, password)?;
        let record = key.seal(b"message:1", b"private message")?;
        assert_ne!(record, key.seal(b"message:1", b"private message")?);
        drop(key);

        fs::copy(&path, &backup)?;
        assert!(matches!(
            ProfileKey::create(&path, b"replacement password"),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(&path)?, fs::read(&backup)?);
        assert!(ProfileKey::open(&path, b"wrong password").is_err());
        fs::write(&path, b"interrupted write")?;
        assert!(ProfileKey::open(&path, password).is_err());

        let restored = ProfileKey::open(&backup, password)?;
        assert_eq!(
            &restored.open_record(b"message:1", &record)?[..],
            b"private message"
        );
        assert!(restored.open_record(b"message:2", &record).is_err());
        let mut altered = record;
        altered[NONCE_LEN] ^= 1;
        assert!(restored.open_record(b"message:1", &altered).is_err());
        Ok(())
    }
}
