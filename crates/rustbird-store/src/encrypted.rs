// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Encrypted message storage. The catalog is the commit point: it can only
//! reference an object after that object's ciphertext has been synced.

use crate::{Store, StoreError, StoreResult};
use rustbird_core::profile_key::ProfileKey;
use rustbird_core::{
    create_private_file, replace_private_file, Attachment, Flags, Message, MessageMeta,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEY_FILE: &str = "profile.key";
const LOCK_FILE: &str = "profile.lock";
const CATALOG_FILE: &str = "catalog";
const CATALOG_CONTEXT: &[u8] = b"rustbird:mail-catalog:1";
const OBJECT_PREFIX: &[u8] = b"rustbird:mail-object:1:";
const ZOHO_ACCOUNT_FILE: &str = "zoho-account";
const ZOHO_ACCOUNT_CONTEXT: &[u8] = b"rustbird:zoho-account:1";

type ObjectId = [u8; 16];
type Catalog = BTreeMap<String, BTreeMap<String, Entry>>;

#[derive(Serialize, Deserialize)]
struct Entry {
    object: ObjectId,
    meta: MessageMeta,
}

/// Owns the exclusive lock and key for one encrypted mail directory.
pub struct EncryptedMailStore {
    root: PathBuf,
    key: ProfileKey,
    // A failed commit invalidates this handle even if rename already succeeded.
    catalog: Option<Catalog>,
    _lock: File,
}

impl EncryptedMailStore {
    /// Initialize an empty encrypted mail profile.
    pub fn create(root: &Path, password: &[u8]) -> StoreResult<Self> {
        Self::new_directory(root, password)?.publish_initial_catalog(Catalog::new())
    }

    /// Copy an existing Maildir to a new directory. The source is read-only
    /// and the destination is not openable until the full catalog is published.
    pub fn import_maildir(source: &Store, root: &Path, password: &[u8]) -> StoreResult<Self> {
        Self::import_maildir_with_account(source, root, password, None)
    }

    /// Publish the catalog only after both the messages and account are copied.
    pub fn import_maildir_with_account(
        source: &Store,
        root: &Path,
        password: &[u8],
        account: Option<&[u8]>,
    ) -> StoreResult<Self> {
        if parent_directory(root)
            .canonicalize()?
            .starts_with(source.root().canonicalize()?)
        {
            return Err(StoreError::Invalid(
                "The encrypted profile must be outside the source Maildir".into(),
            ));
        }
        let store = Self::new_directory(root, password)?;
        let mut catalog = Catalog::new();
        for folder in source.list_folders()? {
            let entries = catalog.entry(folder.clone()).or_default();
            for meta in source.list_messages_shared(&folder)?.iter() {
                let raw = Zeroizing::new(source.read_raw(&folder, &meta.id)?);
                let object = store.write_object(&raw)?;
                let written = store.read_object(&object)?;
                if *written != *raw {
                    return Err(StoreError::Invalid(
                        "Imported mail verification failed".into(),
                    ));
                }
                entries.insert(
                    meta.id.clone(),
                    Entry {
                        object,
                        meta: meta.clone(),
                    },
                );
            }
        }
        if let Some(account) = account {
            store.write_zoho_account(account)?;
        }
        store.publish_initial_catalog(catalog)
    }

    /// Open and authenticate the catalog; never recreate a missing catalog.
    pub fn open(root: &Path, password: &[u8]) -> StoreResult<Self> {
        let lock = lock_directory(root)?;
        let ciphertext = fs::read(root.join(CATALOG_FILE))?;
        let key = ProfileKey::open(&root.join(KEY_FILE), password)?;
        let raw = key.open_record(CATALOG_CONTEXT, &ciphertext)?;
        let catalog = serde_json::from_slice(&raw).map_err(io::Error::from)?;
        Ok(Self {
            root: root.into(),
            key,
            catalog: Some(catalog),
            _lock: lock,
        })
    }

    pub fn list_folders(&self) -> StoreResult<Vec<String>> {
        Ok(self.catalog()?.keys().cloned().collect())
    }

    pub fn has_message(&self, id: &str) -> StoreResult<bool> {
        Ok(self
            .catalog()?
            .values()
            .any(|folder| folder.contains_key(id)))
    }

    pub fn read_zoho_account(&self) -> StoreResult<Zeroizing<Vec<u8>>> {
        self.catalog()?;
        let bytes = fs::read(self.root.join(ZOHO_ACCOUNT_FILE))?;
        Ok(self.key.open_record(ZOHO_ACCOUNT_CONTEXT, &bytes)?)
    }

    pub fn save_zoho_account(&mut self, bytes: &[u8]) -> StoreResult<()> {
        self.catalog()?;
        self.write_zoho_account(bytes)
    }

    fn write_zoho_account(&self, bytes: &[u8]) -> StoreResult<()> {
        let ciphertext = self.key.seal(ZOHO_ACCOUNT_CONTEXT, bytes)?;
        replace_private_file(&self.root.join(ZOHO_ACCOUNT_FILE), |file| {
            file.write_all(&ciphertext)
        })?;
        Ok(())
    }

    pub fn list_messages(&self, folder: &str) -> StoreResult<Vec<MessageMeta>> {
        let Some(entries) = self.catalog()?.get(folder) else {
            return Ok(Vec::new());
        };
        let mut messages: Vec<_> = entries.values().map(|e| e.meta.clone()).collect();
        messages.sort_by_key(|message| std::cmp::Reverse(message.effective_date()));
        Ok(messages)
    }

    pub fn read_message(&self, folder: &str, id: &str) -> StoreResult<Message> {
        let entry = self.entry(folder, id)?;
        let raw = self.read_object(&entry.object)?;
        let mut message = rustbird_mime::parse_message_lazy_attachments(&raw);
        message.id = entry.meta.id.clone();
        message.folder = entry.meta.folder.to_string();
        message.flags = entry.meta.flags;
        message.tags = entry.meta.tags.clone();
        message.internal_date = entry.meta.internal_date;
        message.size = raw.len() as u64;
        Ok(message)
    }

    pub fn read_attachment(
        &self,
        folder: &str,
        id: &str,
        part_index: usize,
    ) -> StoreResult<Attachment> {
        let raw = self.read_object(&self.entry(folder, id)?.object)?;
        rustbird_mime::parse_attachment(&raw, part_index).ok_or_else(|| {
            StoreError::NotFound(format!("attachment {} in {}#{}", part_index, folder, id))
        })
    }

    /// Insert a stable remote message ID once, even if syncing is retried.
    pub fn insert_message(
        &mut self,
        folder: &str,
        id: &str,
        flags: Flags,
        raw: &[u8],
    ) -> StoreResult<bool> {
        if self
            .catalog()?
            .get(folder)
            .is_some_and(|entries| entries.contains_key(id))
        {
            return Ok(false);
        }
        self.write_message(folder, id, flags, raw)?;
        Ok(true)
    }

    pub fn save_draft(&mut self, id: Option<&str>, raw: &[u8]) -> StoreResult<String> {
        use rustbird_core::FOLDER_DRAFTS;
        match id {
            Some(id) => {
                let previous = self.entry(FOLDER_DRAFTS, id)?.object;
                self.write_message(FOLDER_DRAFTS, id, Flags::DRAFT | Flags::SEEN, raw)?;
                let _ = fs::remove_file(self.object_path(&previous));
                Ok(id.into())
            }
            None => self.append_message(FOLDER_DRAFTS, Flags::DRAFT | Flags::SEEN, raw),
        }
    }

    pub fn remove_draft(&mut self, id: &str) -> StoreResult<()> {
        use rustbird_core::FOLDER_DRAFTS;
        let object = self.entry(FOLDER_DRAFTS, id)?.object;
        let mut catalog = self.catalog.take().ok_or_else(reopen_required)?;
        if let Some(drafts) = catalog.get_mut(FOLDER_DRAFTS) {
            drafts.remove(id);
        }
        self.commit_catalog(catalog)?;
        let _ = fs::remove_file(self.object_path(&object));
        Ok(())
    }

    fn write_message(
        &mut self,
        folder: &str,
        id: &str,
        flags: Flags,
        raw: &[u8],
    ) -> StoreResult<()> {
        let object = self.write_object(raw)?;
        let mut message = rustbird_mime::parse_message_lazy_attachments(raw);
        message.id = id.into();
        message.folder = folder.into();
        message.flags = flags;
        message.size = raw.len() as u64;
        message.internal_date = Some(rustbird_mime::now_unix());

        let mut catalog = self.catalog.take().ok_or_else(reopen_required)?;
        catalog.entry(folder.into()).or_default().insert(
            id.into(),
            Entry {
                object,
                meta: message.meta(),
            },
        );
        self.commit_catalog(catalog)
    }

    fn commit_catalog(&mut self, catalog: Catalog) -> StoreResult<()> {
        let ciphertext = self.seal_catalog(&catalog)?;
        replace_private_file(&self.root.join(CATALOG_FILE), |file| {
            file.write_all(&ciphertext)
        })?;
        self.catalog = Some(catalog);
        Ok(())
    }

    pub fn append_message(
        &mut self,
        folder: &str,
        flags: Flags,
        raw: &[u8],
    ) -> StoreResult<String> {
        let id = object_name("local-", &random_object_id()?);
        if !self.insert_message(folder, &id, flags, raw)? {
            return Err(StoreError::Invalid(
                "Duplicate local message identifier".into(),
            ));
        }
        Ok(id)
    }

    fn publish_initial_catalog(mut self, catalog: Catalog) -> StoreResult<Self> {
        let ciphertext = self.seal_catalog(&catalog)?;
        create_private_file(&self.root.join(CATALOG_FILE), |file| {
            file.write_all(&ciphertext)
        })?;
        self.catalog = Some(catalog);
        Ok(self)
    }

    fn new_directory(root: &Path, password: &[u8]) -> StoreResult<Self> {
        if password.is_empty() {
            return Err(StoreError::Invalid("Empty profile password".into()));
        }
        let mut directory = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(root)?;
        create_private_file(&root.join(LOCK_FILE), |_| Ok(()))?;
        let lock = lock_directory(root)?;
        let key = ProfileKey::create(&root.join(KEY_FILE), password)?;
        #[cfg(unix)]
        File::open(parent_directory(root))?.sync_all()?;
        Ok(Self {
            root: root.into(),
            key,
            catalog: None,
            _lock: lock,
        })
    }

    fn catalog(&self) -> StoreResult<&Catalog> {
        self.catalog.as_ref().ok_or_else(reopen_required)
    }

    fn entries(&self, folder: &str) -> StoreResult<&BTreeMap<String, Entry>> {
        self.catalog()?
            .get(folder)
            .ok_or_else(|| StoreError::NotFound(folder.into()))
    }

    fn entry(&self, folder: &str, id: &str) -> StoreResult<&Entry> {
        self.entries(folder)?
            .get(id)
            .ok_or_else(|| StoreError::NotFound(id.into()))
    }

    fn seal_catalog(&self, catalog: &Catalog) -> StoreResult<Vec<u8>> {
        let plaintext = Zeroizing::new(serde_json::to_vec(catalog).map_err(io::Error::from)?);
        Ok(self.key.seal(CATALOG_CONTEXT, &plaintext)?)
    }

    fn write_object(&self, raw: &[u8]) -> StoreResult<ObjectId> {
        let id = random_object_id()?;
        let ciphertext = self.key.seal(&object_context(&id), raw)?;
        create_private_file(&self.object_path(&id), |file| file.write_all(&ciphertext))?;
        Ok(id)
    }

    fn read_object(&self, id: &ObjectId) -> StoreResult<Zeroizing<Vec<u8>>> {
        let ciphertext = fs::read(self.object_path(id))?;
        Ok(self.key.open_record(&object_context(id), &ciphertext)?)
    }

    fn object_path(&self, id: &ObjectId) -> PathBuf {
        self.root.join(object_name("mail-", id))
    }
}

fn object_name(prefix: &str, id: &ObjectId) -> String {
    let mut name = String::from(prefix);
    for byte in id {
        write!(name, "{byte:02x}").expect("formatting into a string cannot fail");
    }
    name
}

fn random_object_id() -> io::Result<ObjectId> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(id)
}

fn object_context(id: &ObjectId) -> Vec<u8> {
    [OBJECT_PREFIX, id.as_slice()].concat()
}

fn parent_directory(root: &Path) -> &Path {
    root.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn lock_directory(root: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .open(root.join(LOCK_FILE))?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

fn reopen_required() -> StoreError {
    StoreError::Invalid("Reopen the encrypted profile after a failed catalog commit".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maildir_import_and_interrupted_append() -> StoreResult<()> {
        let scratch = tempfile::tempdir()?;
        let source = Store::new(scratch.path().join("source"));
        source.init()?;
        let original =
            b"From: bob@example.test\r\nSubject: Private subject\r\nMIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=\"mail\"\r\n\r\n\
            --mail\r\nContent-Type: text/plain\r\n\r\nConfidential body\r\n\
            --mail\r\nContent-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"private.txt\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\n\
            YXR0YWNobWVudCBieXRlcw==\r\n--mail--\r\n";
        let original_id = source.add_message("Inbox", original, Flags::SEEN)?;
        let root = scratch.path().join("vault");
        let password = b"test profile passphrase";
        assert!(EncryptedMailStore::import_maildir(
            &source,
            &source.root().join(".vault"),
            password
        )
        .is_err());
        let store = EncryptedMailStore::import_maildir(&source, &root, password)?;
        assert!(store.list_folders()?.contains(&"Inbox".to_string()));
        assert_eq!(store.list_messages("Inbox")?[0].flags, Flags::SEEN);
        assert!(EncryptedMailStore::open(&root, password).is_err());

        // This is the on-disk state left by a crash after object creation,
        // before the catalog rename. Reopening must ignore the orphan.
        store.write_object(b"uncommitted message")?;
        drop(store);
        let mut store = EncryptedMailStore::open(&root, password)?;
        let message = store.read_message("Inbox", &original_id)?;
        assert_eq!(message.subject, "Private subject");
        let part = message.attachments[0].part_index.unwrap();
        let attachment = store.read_attachment("Inbox", &original_id, part)?;
        assert_eq!(attachment.filename.as_deref(), Some("private.txt"));
        assert_eq!(attachment.data, b"attachment bytes");
        assert_eq!(store.list_messages("Inbox")?.len(), 1);
        assert!(store.insert_message("Inbox", "remote-1", Flags::default(), original)?);
        assert!(!store.insert_message("Inbox", "remote-1", Flags::SEEN, original)?);
        drop(store);
        let store = EncryptedMailStore::open(&root, password)?;
        assert_eq!(store.list_messages("Inbox")?.len(), 2);
        assert_eq!(source.read_raw("Inbox", &original_id)?, original);
        for file in fs::read_dir(root)? {
            let bytes = fs::read(file?.path())?;
            for plaintext in [
                b"Private subject".as_slice(),
                b"Confidential body",
                b"remote-1",
                b"private.txt",
                b"attachment bytes",
                b"YXR0YWNobWVudCBieXRlcw==",
            ] {
                assert!(!bytes
                    .windows(plaintext.len())
                    .any(|window| window == plaintext));
            }
        }
        Ok(())
    }
}
