// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Behaviour modelled on Mozilla Thunderbird's nsIMsgSend /
// nsIMsgCompDeliverMode (MPL-2.0); see NOTICE.

//! Deliver or file a composed message: SMTP send + copy to Sent, save
//! as draft, or queue in the Outbox (Send Later). Thunderbird
//! equivalent: nsIMsgSend / nsIMsgCompDeliverMode.

use crate::{AppError, AppResult};
use rustbird_core::*;
use rustbird_proto::zoho::{OutgoingMail, ZohoClient};
use rustbird_proto::{authenticate_imap, authenticate_smtp, connect_imap, connect_smtp};
use rustbird_store::{Store, UidMap};
use std::path::Path;

/// Result of a successful delivery.
#[derive(Clone, Debug)]
pub struct Sent {
    /// Server's reply or a delivery status message.
    pub server_reply: String,
    /// Maildir key of the copy filed in Sent, when saved locally.
    pub sent_key: Option<String>,
}

/// Envelope recipients: To + Cc + Bcc addresses.
fn envelope_recipients(msg: &ComposeMessage) -> Vec<String> {
    msg.to
        .iter()
        .chain(msg.cc.iter())
        .chain(msg.bcc.iter())
        .map(|a| a.email.clone())
        .collect()
}

/// Deliver through the account's configured transport and file a copy in Sent.
pub fn send_message(
    store: &Store,
    profile_dir: &Path,
    account: &Account,
    msg: &ComposeMessage,
    raw: &[u8],
) -> AppResult<Sent> {
    if let Some(config) = &account.zoho {
        return send_zoho(store, profile_dir, account, config, msg, raw);
    }
    let Some(smtp) = &account.smtp else {
        return Err(AppError::Msg(
            "account has no SMTP server configured".into(),
        ));
    };
    let mut client = connect_smtp(smtp)?;
    client.ehlo("rustbird.local")?;
    if smtp.oauth.is_some() || !smtp.username.is_empty() {
        authenticate_smtp(&mut client, smtp, profile_dir)?;
    }
    client.mail_from(&account.email)?;
    for r in envelope_recipients(msg) {
        client.rcpt_to(&r)?;
    }
    let server_reply = client.data(raw)?.trim().to_string();
    let _ = client.quit();
    let sent_key = file_in(store, FOLDER_SENT, raw, Flags::SEEN)?;
    append_to_imap(
        profile_dir,
        account,
        FOLDER_SENT,
        &sent_key,
        raw,
        Flags::SEEN,
    );
    Ok(Sent {
        server_reply,
        sent_key: Some(sent_key),
    })
}

fn send_zoho(
    store: &Store,
    profile_dir: &Path,
    account: &Account,
    config: &ZohoConfig,
    msg: &ComposeMessage,
    raw: &[u8],
) -> AppResult<Sent> {
    zoho_deliver(account, config, msg, |id, mail| {
        let client = {
            let _lock = crate::sync::lock_account(profile_dir, &account.id)?;
            ZohoClient::open(
                profile_dir,
                &crate::accounts::zoho_token_path(profile_dir, &account.id),
                config,
            )?
        };
        Ok(client.send(id, mail)?)
    })?;
    Ok(zoho_sent(file_in(store, FOLDER_SENT, raw, Flags::SEEN)))
}

pub(crate) fn zoho_deliver(
    account: &Account,
    config: &ZohoConfig,
    msg: &ComposeMessage,
    send: impl FnOnce(u64, &OutgoingMail<'_>) -> AppResult<()>,
) -> AppResult<()> {
    if msg.to.is_empty()
        || !msg.attachments.is_empty()
        || msg.in_reply_to.is_some()
        || !msg.references.is_empty()
    {
        return Err(AppError::Msg(
            "Zoho send needs a To address and supports new messages without attachments".into(),
        ));
    }
    let addresses = |list: &[MailAddress]| {
        list.iter()
            .map(|a| a.email.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    let signature = msg.signature.as_deref();
    let (format, body) = match msg.html_body.as_deref().filter(|h| !h.trim().is_empty()) {
        Some(html) => ("html", rustbird_mime::with_signature_html(html, signature)),
        None => (
            "plaintext",
            rustbird_mime::with_signature(&msg.text_body, signature),
        ),
    };
    send(
        config.account_id,
        &OutgoingMail {
            from_address: &account.email,
            to_address: addresses(&msg.to),
            cc_address: addresses(&msg.cc),
            bcc_address: addresses(&msg.bcc),
            subject: &msg.subject,
            content: &body,
            mail_format: format,
        },
    )
}

pub(crate) fn zoho_sent(copy: Result<String, impl std::fmt::Display>) -> Sent {
    // Delivery already succeeded. A local write failure must not invite a retry.
    match copy {
        Ok(key) => Sent {
            server_reply: "accepted by Zoho".into(),
            sent_key: Some(key),
        },
        Err(e) => Sent {
            server_reply: format!(
                "accepted by Zoho; could not save the local Sent copy: {}",
                e
            ),
            sent_key: None,
        },
    }
}

/// Save as a draft; returns the Maildir key. When an IMAP account
/// is given, the draft is also APPENDed to the server Drafts
/// folder (best-effort, see `append_to_imap`).
pub fn save_draft(
    store: &Store,
    profile_dir: &Path,
    account: Option<&Account>,
    raw: &[u8],
) -> AppResult<String> {
    let key = file_in(store, FOLDER_DRAFTS, raw, Flags::DRAFT | Flags::SEEN)?;
    if let Some(acc) = account {
        append_to_imap(
            profile_dir,
            acc,
            FOLDER_DRAFTS,
            &key,
            raw,
            Flags::SEEN | Flags::DRAFT,
        );
    }
    Ok(key)
}

/// APPEND the just-filed local Sent/Drafts copy to the server so
/// other clients see it. Best-effort by design: SMTP delivery (for
/// Sent) has already happened, so any IMAP failure — including the
/// per-account sync lock being held by a running sync, whose UID
/// map rewrite we must not race — leaves the local copy only
/// (a later sync may then download a second server copy if the
/// APPEND actually landed). On success the new UID is registered
/// in the account UID map + flag baseline under the sync lock.
fn append_to_imap(
    profile_dir: &Path,
    account: &Account,
    local_folder: &str,
    key: &str,
    raw: &[u8],
    flags: Flags,
) {
    let Some(cfg) = &account.imap else { return };
    let Ok(_lock) = crate::sync::lock_account(profile_dir, &account.id) else {
        return;
    };
    let Ok(mut client) = connect_imap(cfg) else {
        return;
    };
    if authenticate_imap(&mut client, cfg, profile_dir).is_err() {
        return;
    }
    let remote_list: Vec<String> = client
        .list_folders_detailed()
        .unwrap_or_default()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let Some(remote) = rustbird_store::condstore::resolve_remote_folder(
        local_folder,
        &remote_list,
        Some(&mut client),
    ) else {
        return;
    };
    let pair = client.append(&remote, raw, flags).unwrap_or(None);
    let _ = client.logout();
    let Some((uv, uid)) = pair else { return };
    let map_path = profile_dir
        .join("sync")
        .join(format!("{}-imap.json", account.id));
    let mut uidmap = UidMap::load(&map_path);
    uidmap
        .entries
        .insert(format!("{}#{}#{}", remote, uv, uid), key.to_string());
    let _ = uidmap.save(&map_path);
    let cond_path = profile_dir
        .join("sync")
        .join(format!("{}-condstore.json", account.id));
    let mut state = rustbird_store::condstore::CondstoreState::load(&cond_path);
    state.record_flags(&remote, uv, uid, flags);
    let _ = state.save(&cond_path);
}

/// Queue in the Outbox for Send Later; returns the Maildir key.
pub fn queue_outbox(store: &Store, raw: &[u8]) -> AppResult<String> {
    file_in(store, FOLDER_OUTBOX, raw, Flags::SEEN)
}

fn file_in(store: &Store, folder: &str, raw: &[u8], flags: Flags) -> AppResult<String> {
    if !store.folder_exists(folder) {
        store.create_folder(folder)?;
    }
    Ok(store.add_message(folder, raw, flags)?)
}
