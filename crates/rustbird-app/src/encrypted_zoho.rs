// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Zoho operations for an unlocked encrypted profile with one account.

use crate::send::{zoho_deliver, zoho_sent, Sent};
use crate::{AppError, AppResult};
use rustbird_core::{Account, ComposeMessage, Flags, ZohoConfig, FOLDER_INBOX, FOLDER_SENT};
use rustbird_proto::zoho::{InboxMessage, OutgoingMail, ZohoClient, ZohoTokens, PAGE_SIZE};
use rustbird_store::{encrypted::EncryptedMailStore, Store, StoreError};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct AccountState {
    account: Account,
    tokens: ZohoTokens,
}

/// Copy the existing credentials without changing the original profile.
pub fn import_account(
    store: &mut EncryptedMailStore,
    source_profile: &Path,
    account: &Account,
) -> AppResult<()> {
    if existing_account(store)?.is_some() {
        return Err(AppError::Msg(
            "The encrypted profile already has a Zoho account".into(),
        ));
    }
    save(store, &legacy_account(source_profile, account)?)
}

/// Copy the mail and the single Zoho account before making the vault openable.
pub fn import_profile(
    source: &Path,
    destination: &Path,
    password: &[u8],
) -> AppResult<EncryptedMailStore> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.canonicalize()?.starts_with(source.canonicalize()?) {
        return Err(AppError::Msg(
            "Choose a destination outside the original profile".into(),
        ));
    }
    let accounts = std::fs::read(source.join("accounts.json")).map(|bytes| {
        serde_json::from_slice::<rustbird_core::Profile>(&bytes).map_err(io::Error::from)
    });
    let profile = match accounts {
        Ok(profile) => profile?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Default::default(),
        Err(error) => return Err(error.into()),
    };
    let credentials = match profile.accounts.as_slice() {
        [] => None,
        [account] => Some(encode(&legacy_account(source, account)?)?),
        _ => {
            return Err(AppError::Msg(
                "This mode can import only a single Zoho account".into(),
            ))
        }
    };
    Ok(EncryptedMailStore::import_maildir_with_account(
        &Store::new(source.join("Mail")),
        destination,
        password,
        credentials.as_ref().map(|bytes| bytes.as_slice()),
    )?)
}

fn legacy_account(source_profile: &Path, account: &Account) -> AppResult<AccountState> {
    config(account)?;
    let tokens = ZohoClient::import_tokens(
        source_profile,
        &crate::accounts::zoho_token_path(source_profile, &account.id),
        config(account)?,
    )?;
    let mut account = account.clone();
    if let Some(config) = &mut account.zoho {
        config.client_secret_env.clear();
    }
    Ok(AccountState { account, tokens })
}

/// Connect or reauthorize the same Zoho mailbox. Credentials go straight
/// into the encrypted profile, not into the regular account/token files.
pub fn provision_account(
    store: &mut EncryptedMailStore,
    email: Option<&str>,
    name: Option<&str>,
    client_id: &str,
    secret: &str,
    code: &str,
) -> AppResult<Account> {
    if [client_id, secret, code]
        .iter()
        .any(|value| value.trim().is_empty())
    {
        return Err(AppError::Msg(
            "Zoho needs a client ID, client secret and authorization code".into(),
        ));
    }
    let existing = existing_account(store)?;
    let email = email
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .or_else(|| existing.as_ref().map(|account| account.email.as_str()));
    let auth = ZohoClient::authorize_encrypted(email, client_id, secret, code)?;
    if let Some(existing) = &existing {
        if config(existing)?.account_id != auth.account_id {
            return Err(AppError::Msg(
                "Connect the same Zoho mailbox to reauthorize it".into(),
            ));
        }
    }
    let account = Account {
        id: existing
            .as_ref()
            .map(|account| account.id.clone())
            .unwrap_or_else(|| format!("zoho-{}", auth.account_id)),
        name: name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .or_else(|| existing.as_ref().map(|account| account.name.as_str()))
            .unwrap_or(&auth.email)
            .into(),
        email: auth.email.clone(),
        imap: None,
        pop3: None,
        smtp: None,
        zoho: Some(ZohoConfig {
            account_id: auth.account_id,
            client_id: client_id.into(),
            client_secret_env: String::new(),
        }),
        signature: existing.and_then(|account| account.signature),
        sync_exclude_folders: Vec::new(),
    };
    save(
        store,
        &AccountState {
            account: account.clone(),
            tokens: auth.into_tokens(),
        },
    )?;
    Ok(account)
}

pub fn existing_account(store: &EncryptedMailStore) -> AppResult<Option<Account>> {
    match load(store) {
        Ok(state) => Ok(Some(state.account)),
        Err(AppError::Store(StoreError::Io(error))) if error.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn sync_inbox(
    store: &mut EncryptedMailStore,
    cancelled: impl Fn() -> bool,
) -> AppResult<usize> {
    let (account, client) = connect(store, ZohoClient::open_encrypted)?;
    if cancelled() {
        return Ok(0);
    }
    let account_id = config(&account)?.account_id;
    let inbox = client.inbox_id(account_id)?;
    receive(
        store,
        account_id,
        cancelled,
        |start| Ok(client.inbox_page(account_id, inbox, start)?),
        |id| Ok(client.original(account_id, id)?),
    )
}

pub fn send_message(
    store: &mut EncryptedMailStore,
    message: &ComposeMessage,
    raw: &[u8],
) -> AppResult<Sent> {
    let (account, client) = connect(store, ZohoClient::open_encrypted)?;
    send(store, &account, message, raw, |id, mail| {
        Ok(client.send(id, mail)?)
    })
}

fn config(account: &Account) -> AppResult<&ZohoConfig> {
    account
        .zoho
        .as_ref()
        .ok_or_else(|| AppError::Msg("The profile has no Zoho configuration".into()))
}

fn load(store: &EncryptedMailStore) -> AppResult<AccountState> {
    let bytes = store.read_zoho_account()?;
    let state: AccountState = serde_json::from_slice(&bytes).map_err(io::Error::from)?;
    config(&state.account)?;
    Ok(state)
}

fn save(store: &mut EncryptedMailStore, state: &AccountState) -> AppResult<()> {
    store.save_zoho_account(&encode(state)?)?;
    Ok(())
}

fn encode(state: &AccountState) -> AppResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        serde_json::to_vec(state).map_err(io::Error::from)?,
    ))
}

fn connect<T>(
    store: &mut EncryptedMailStore,
    open: impl FnOnce(&ZohoConfig, &mut ZohoTokens) -> rustbird_proto::ProtoResult<(T, bool)>,
) -> AppResult<(Account, T)> {
    let mut state = load(store)?;
    let (client, refreshed) = open(config(&state.account)?, &mut state.tokens)?;
    if refreshed {
        save(store, &state)?;
    }
    Ok((state.account, client))
}

fn receive(
    store: &mut EncryptedMailStore,
    account_id: u64,
    cancelled: impl Fn() -> bool,
    mut page: impl FnMut(usize) -> AppResult<Vec<InboxMessage>>,
    mut original: impl FnMut(u64) -> AppResult<String>,
) -> AppResult<usize> {
    let mut start = 1;
    let mut added = 0;
    loop {
        if cancelled() {
            return Ok(added);
        }
        let messages = page(start)?;
        let count = messages.len();
        for message in messages {
            if cancelled() {
                return Ok(added);
            }
            let key = format!("zoho-{account_id}-{}", message.message_id);
            if store.has_message(&key)? {
                continue;
            }
            let raw = Zeroizing::new(original(message.message_id)?);
            if cancelled() {
                return Ok(added);
            }
            let flags = if message.status.eq_ignore_ascii_case("read") {
                Flags::SEEN
            } else {
                Flags::default()
            };
            if store.insert_message(FOLDER_INBOX, &key, flags, raw.as_bytes())? {
                added += 1;
            }
        }
        if count < PAGE_SIZE {
            return Ok(added);
        }
        start += count;
    }
}

fn send(
    store: &mut EncryptedMailStore,
    account: &Account,
    message: &ComposeMessage,
    raw: &[u8],
    transmit: impl FnOnce(u64, &OutgoingMail<'_>) -> AppResult<()>,
) -> AppResult<Sent> {
    zoho_deliver(account, config(account)?, message, transmit)?;
    Ok(zoho_sent(store.append_message(
        FOLDER_SENT,
        Flags::SEEN,
        raw,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbird_core::MailAddress;
    use std::fs;

    #[test]
    fn encrypted_zoho_self_send_and_retry() -> AppResult<()> {
        let scratch = tempfile::tempdir()?;
        let source = scratch.path().join("legacy");
        fs::create_dir_all(source.join("sync"))?;
        let root = scratch.path().join("encrypted");
        let password = b"test profile passphrase";
        let account = Account {
            id: "test-zoho".into(),
            name: "Test account".into(),
            email: "me@example.test".into(),
            imap: None,
            smtp: None,
            pop3: None,
            zoho: Some(ZohoConfig {
                account_id: 9007199254740993,
                client_id: "fixture-client-id".into(),
                client_secret_env: String::new(),
            }),
            signature: None,
            sync_exclude_folders: Vec::new(),
        };
        let legacy_path = crate::accounts::zoho_token_path(&source, &account.id);
        let legacy = br#"{"refresh_token":"fixture-refresh","access_token":"fixture-access","access_expires_at":4102444800,"client_secret":"fixture-secret"}"#;
        fs::write(&legacy_path, legacy)?;
        rustbird_core::Profile {
            accounts: vec![account.clone()],
        }
        .save(&source)?;
        let maildir = Store::new(source.join("Mail"));
        maildir.init()?;
        let imported =
            b"From: sender@example.test\r\nSubject: Imported mail\r\n\r\nLegacy body\r\n";
        let imported_id = maildir.add_message(FOLDER_INBOX, imported, Flags::SEEN)?;
        assert!(import_profile(&source, &source.join("vault"), password).is_err());
        let mut store = import_profile(&source, &root, password)?;
        assert!(import_account(&mut store, &source, &account).is_err());
        assert_eq!(fs::read(&legacy_path)?, legacy);
        assert_eq!(maildir.read_raw(FOLDER_INBOX, &imported_id)?, imported);

        let (loaded_account, _) = connect(&mut store, ZohoClient::open_encrypted)?;
        assert_eq!(loaded_account, account);
        connect(&mut store, |_, tokens| {
            *tokens = serde_json::from_str(
                r#"{"refresh_token":"fixture-renewed","access_token":"fixture-new-access","access_expires_at":4102444800,"client_secret":"fixture-secret"}"#,
            ).unwrap();
            Ok(((), true))
        })?;

        let raw = "From: me@example.test\r\nTo: me@example.test\r\nSubject: Encrypted subject\r\n\r\nPrivate message body\r\n";
        let message = ComposeMessage {
            from: MailAddress {
                email: account.email.clone(),
                ..Default::default()
            },
            to: vec![MailAddress {
                email: account.email.clone(),
                ..Default::default()
            }],
            subject: "Encrypted subject".into(),
            text_body: "Private message body".into(),
            ..Default::default()
        };
        let account_id = config(&account)?.account_id;
        let mut delivered = false;
        let sent = send(
            &mut store,
            &account,
            &message,
            raw.as_bytes(),
            |id, mail| {
                assert_eq!(id, account_id);
                assert_eq!(mail.to_address, account.email);
                assert_eq!(mail.content, message.text_body);
                delivered = true;
                Ok(())
            },
        )?;
        assert!(delivered);
        let sent_id = sent.sent_key.unwrap();

        let mut original_requests = 0;
        let page = |start| {
            assert_eq!(start, 1);
            Ok(vec![InboxMessage {
                message_id: 9007199254740995,
                status: "read".into(),
            }])
        };
        let mut original = |id| {
            assert_eq!(id, 9007199254740995);
            original_requests += 1;
            Ok(raw.into())
        };
        assert_eq!(
            receive(
                &mut store,
                account_id,
                || true,
                |_| panic!("cancelled sync called Zoho"),
                &mut original
            )?,
            0
        );
        assert_eq!(
            receive(&mut store, account_id, || false, page, &mut original)?,
            1
        );
        drop(store);
        let mut store = EncryptedMailStore::open(&root, password)?;
        assert_eq!(
            receive(&mut store, account_id, || false, page, &mut original)?,
            0
        );
        assert_eq!(original_requests, 1);
        let inbox = store.list_messages(FOLDER_INBOX)?;
        assert_eq!(inbox.len(), 2);
        assert!(inbox.iter().all(|row| row.flags == Flags::SEEN));
        assert_eq!(
            store.read_message(FOLDER_SENT, &sent_id)?.subject,
            message.subject
        );
        let state = store.read_zoho_account()?;
        assert!(state
            .windows(b"fixture-renewed".len())
            .any(|bytes| bytes == b"fixture-renewed"));

        let draft = store.save_draft(None, b"Subject: first draft\r\n\r\nfirst draft body")?;
        assert_eq!(
            store.save_draft(
                Some(&draft),
                b"Subject: updated draft\r\n\r\nupdated draft body"
            )?,
            draft
        );
        drop(store);

        let backup = scratch.path().join("restored");
        fs::create_dir(&backup)?;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let bytes = fs::read(entry.path())?;
            for secret in [
                account.email.as_bytes(),
                raw.as_bytes(),
                b"Encrypted subject",
                b"Private message body",
                b"fixture-secret",
                b"fixture-renewed",
                b"fixture-new-access",
                b"Legacy body",
                b"updated draft body",
            ] {
                assert!(!bytes.windows(secret.len()).any(|window| window == secret));
            }
            fs::copy(entry.path(), backup.join(entry.file_name()))?;
        }
        assert!(EncryptedMailStore::open(&backup, b"wrong passphrase").is_err());
        let mut restored = EncryptedMailStore::open(&backup, password)?;
        assert_eq!(existing_account(&restored)?, Some(account));
        assert_eq!(
            restored.read_message(FOLDER_INBOX, &imported_id)?.subject,
            "Imported mail"
        );
        assert_eq!(
            restored.read_message(FOLDER_SENT, &sent_id)?.subject,
            message.subject
        );
        assert_eq!(
            restored
                .read_message(rustbird_core::FOLDER_DRAFTS, &draft)?
                .subject,
            "updated draft"
        );
        restored.remove_draft(&draft)?;
        assert!(restored
            .list_messages(rustbird_core::FOLDER_DRAFTS)?
            .is_empty());
        Ok(())
    }
}
