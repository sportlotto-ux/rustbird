// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Zoho Mail REST API and US data center Self Client OAuth.

use crate::oauth::{
    apply_refresh, env_value, now_unix, parse_token_response, TokenEntry, TokenResponse,
};
use crate::{ProtoError, ProtoResult};
use reqwest::blocking::{Client, RequestBuilder};
use rustbird_core::{replace_private_file, ZohoConfig};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use std::path::Path;

const MAIL_URL: &str = "https://mail.zoho.com/api/accounts";
const TOKEN_URL: &str = "https://accounts.zoho.com/oauth/v2/token";
pub const PAGE_SIZE: usize = 200;
pub const SELF_CLIENT_SCOPES: &str =
    "ZohoMail.accounts.READ,ZohoMail.folders.READ,ZohoMail.messages.READ,ZohoMail.messages.CREATE";

pub enum ZohoSecret<'a> {
    Env(&'a str),
    SaveWithTokens(&'a str),
}

#[derive(Deserialize, Serialize)]
pub struct ZohoTokens {
    #[serde(flatten)]
    entry: TokenEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

pub struct ZohoClient {
    http: Client,
    access: String,
}

pub struct ZohoAuthorization {
    pub account_id: u64,
    pub email: String,
    token: ZohoTokens,
}

impl ZohoAuthorization {
    pub fn save(&self, path: &Path) -> ProtoResult<()> {
        save_token(path, &self.token)
    }

    pub fn into_tokens(self) -> ZohoTokens {
        self.token
    }
}

fn protocol(message: impl Into<String>) -> ProtoError {
    ProtoError::Protocol(message.into())
}

fn transport(e: reqwest::Error) -> ProtoError {
    protocol(format!("Zoho: {}", e.without_url()))
}

fn http_client() -> ProtoResult<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(transport)
}

fn token_request(
    http: &Client,
    client_id: &str,
    secret: &str,
    grant_type: &str,
    credential: (&str, &str),
) -> ProtoResult<TokenResponse> {
    let response = http
        .post(TOKEN_URL)
        .form(&[
            ("client_id", client_id),
            ("client_secret", secret),
            ("grant_type", grant_type),
            credential,
        ])
        .send()
        .map_err(transport)?;
    let status = response.status();
    let body = response.text().map_err(transport)?;
    let token = parse_token_response(&body).map_err(ProtoError::Auth)?;
    if !status.is_success() || token.access_token.is_empty() {
        return Err(ProtoError::Auth(format!(
            "Zoho token request failed (HTTP {})",
            status
        )));
    }
    Ok(token)
}

fn secret_from_env(profile: &Path, name: &str) -> ProtoResult<String> {
    env_value(Some(profile), name).ok_or_else(|| {
        if name.is_empty() {
            ProtoError::Auth("Zoho client secret is missing; reconnect the account".into())
        } else {
            ProtoError::Auth(format!("set {} in the environment or <profile>/.env", name))
        }
    })
}

// The app holds the account lock while provisioning or refreshing.
fn save_token(path: &Path, token: &ZohoTokens) -> ProtoResult<()> {
    replace_private_file(path, |file| {
        serde_json::to_writer(file, token).map_err(std::io::Error::from)
    })?;
    Ok(())
}

impl ZohoClient {
    /// Exchange a Self Client code and identify the authorized mailbox.
    pub fn authorize(
        profile: &Path,
        email: Option<&str>,
        client_id: &str,
        credentials: ZohoSecret<'_>,
        code: &str,
    ) -> ProtoResult<ZohoAuthorization> {
        let (secret, save_secret) = match credentials {
            ZohoSecret::Env(name) => (secret_from_env(profile, name)?, false),
            ZohoSecret::SaveWithTokens(secret) => (secret.to_string(), true),
        };
        Self::exchange_code(email, client_id, secret, save_secret, code)
    }

    pub fn authorize_encrypted(
        email: Option<&str>,
        client_id: &str,
        secret: &str,
        code: &str,
    ) -> ProtoResult<ZohoAuthorization> {
        Self::exchange_code(email, client_id, secret.to_string(), true, code)
    }

    fn exchange_code(
        email: Option<&str>,
        client_id: &str,
        secret: String,
        save_secret: bool,
        code: &str,
    ) -> ProtoResult<ZohoAuthorization> {
        let http = http_client()?;
        let tokens = token_request(
            &http,
            client_id,
            &secret,
            "authorization_code",
            ("code", code),
        )?;
        let entry = apply_refresh(&TokenEntry::default(), &tokens, now_unix());
        if entry.refresh_token.is_empty() {
            return Err(ProtoError::Auth(
                "Zoho did not issue a refresh token".into(),
            ));
        }
        let client = Self {
            http,
            access: tokens.access_token,
        };
        let accounts: Vec<Mailbox> = client.request(client.http.get(MAIL_URL))?;
        let mut matches = accounts.into_iter().filter(|a| {
            a.enabled
                && a.kind == "ZOHO_ACCOUNT"
                && !a.primary_email_address.is_empty()
                && email.is_none_or(|e| a.primary_email_address.eq_ignore_ascii_case(e))
        });
        let account = matches.next().ok_or_else(|| {
            ProtoError::Auth("no enabled Zoho mailbox matches the requested address".into())
        })?;
        if matches.next().is_some() {
            return Err(ProtoError::Auth(
                "multiple Zoho mailboxes found; specify the primary email address".into(),
            ));
        }
        Ok(ZohoAuthorization {
            account_id: account.account_id,
            email: account.primary_email_address,
            token: ZohoTokens {
                entry,
                client_secret: save_secret.then_some(secret),
            },
        })
    }

    pub fn open(profile: &Path, token_path: &Path, config: &ZohoConfig) -> ProtoResult<Self> {
        let mut stored = Self::read_token_file(token_path)?;
        let (client, refreshed) = Self::open_tokens(config, &mut stored, || {
            secret_from_env(profile, &config.client_secret_env)
        })?;
        if refreshed {
            save_token(token_path, &stored)?;
        }
        Ok(client)
    }

    pub fn import_tokens(
        profile: &Path,
        token_path: &Path,
        config: &ZohoConfig,
    ) -> ProtoResult<ZohoTokens> {
        let mut stored = Self::read_token_file(token_path)?;
        if stored.client_secret.is_none() {
            stored.client_secret = Some(secret_from_env(profile, &config.client_secret_env)?);
        }
        Ok(stored)
    }

    fn read_token_file(token_path: &Path) -> ProtoResult<ZohoTokens> {
        let bytes = std::fs::read(token_path).map_err(|e| {
            ProtoError::Auth(format!(
                "could not read Zoho tokens: {} — run `rustbird account zoho`",
                e
            ))
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ProtoError::Auth("invalid Zoho token file — reconnect the account".into()))
    }

    /// The owner of the unlocked profile must persist `stored` if refreshed.
    pub fn open_encrypted(
        config: &ZohoConfig,
        stored: &mut ZohoTokens,
    ) -> ProtoResult<(Self, bool)> {
        Self::open_tokens(config, stored, || {
            Err(ProtoError::Auth(
                "Zoho client secret is missing; reconnect the account".into(),
            ))
        })
    }

    fn open_tokens(
        config: &ZohoConfig,
        stored: &mut ZohoTokens,
        legacy_secret: impl FnOnce() -> ProtoResult<String>,
    ) -> ProtoResult<(Self, bool)> {
        let http = http_client()?;
        let now = now_unix();
        if let Some(access) = stored.entry.access_valid(now) {
            return Ok((
                Self {
                    http,
                    access: access.to_string(),
                },
                false,
            ));
        }
        let fallback;
        let secret = match stored.client_secret.as_deref() {
            Some(secret) => secret,
            None => {
                fallback = legacy_secret()?;
                &fallback
            }
        };
        let tokens = token_request(
            &http,
            &config.client_id,
            secret,
            "refresh_token",
            ("refresh_token", &stored.entry.refresh_token),
        )?;
        stored.entry = apply_refresh(&stored.entry, &tokens, now);
        Ok((
            Self {
                http,
                access: tokens.access_token,
            },
            true,
        ))
    }

    pub fn inbox_id(&self, account: u64) -> ProtoResult<u64> {
        let folders: Vec<Folder> =
            self.request(self.http.get(format!("{MAIL_URL}/{account}/folders")))?;
        folders
            .into_iter()
            .find(|f| f.path.eq_ignore_ascii_case("/Inbox"))
            .map(|f| f.folder_id)
            .ok_or_else(|| protocol("Zoho Inbox was not found"))
    }

    pub fn inbox_page(
        &self,
        account: u64,
        folder: u64,
        start: usize,
    ) -> ProtoResult<Vec<InboxMessage>> {
        let request = self
            .http
            .get(format!("{MAIL_URL}/{account}/messages/view"))
            .query(&[
                ("folderId", folder.to_string()),
                ("start", start.to_string()),
                ("limit", PAGE_SIZE.to_string()),
            ])
            .query(&[("sortBy", "messageId"), ("sortorder", "false")]);
        self.request(request)
    }

    pub fn original(&self, account: u64, message: u64) -> ProtoResult<String> {
        let original: Original = self.request(self.http.get(format!(
            "{MAIL_URL}/{account}/messages/{message}/originalmessage"
        )))?;
        Ok(original.content)
    }

    pub fn send(&self, account: u64, mail: &OutgoingMail<'_>) -> ProtoResult<()> {
        let request = self
            .http
            .post(format!("{MAIL_URL}/{account}/messages"))
            .json(mail);
        self.request::<serde_json::Value>(request)?;
        Ok(())
    }

    fn request<T: DeserializeOwned>(&self, request: RequestBuilder) -> ProtoResult<T> {
        let response = request
            .header("Authorization", format!("Zoho-oauthtoken {}", self.access))
            .header("Accept", "application/json")
            .send()
            .map_err(transport)?;
        let http_status = response.status();
        if !http_status.is_success() {
            return Err(protocol(format!(
                "Zoho Mail API returned HTTP {}",
                http_status
            )));
        }
        let envelope: Envelope<T> = response.json().map_err(transport)?;
        if envelope.status.code != 200 {
            return Err(protocol(format!(
                "Zoho Mail API returned status {}",
                envelope.status.code
            )));
        }
        Ok(envelope.data)
    }
}

#[derive(Deserialize)]
struct Envelope<T> {
    status: Status,
    data: T,
}

#[derive(Deserialize)]
struct Status {
    code: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mailbox {
    #[serde(deserialize_with = "mail_id")]
    account_id: u64,
    #[serde(default)]
    primary_email_address: String,
    enabled: bool,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Folder {
    #[serde(deserialize_with = "mail_id")]
    folder_id: u64,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxMessage {
    #[serde(deserialize_with = "mail_id")]
    pub message_id: u64,
    #[serde(default)]
    pub status: String,
}

#[derive(Deserialize)]
struct Original {
    content: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutgoingMail<'a> {
    pub from_address: &'a str,
    pub to_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cc_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bcc_address: String,
    pub subject: &'a str,
    pub content: &'a str,
    pub mail_format: &'a str,
}

fn mail_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Number(u64),
        String(String),
    }
    match Id::deserialize(deserializer)? {
        Id::Number(n) => Ok(n),
        Id::String(s) => s.parse().map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoho_token_files_remain_compatible_with_env_credentials() {
        let old = r#"{"refresh_token":"old-refresh","access_token":"old-access","access_expires_at":100}"#;
        let mut tokens: ZohoTokens = serde_json::from_str(old).unwrap();
        assert_eq!(tokens.entry.refresh_token, "old-refresh");
        assert!(tokens.client_secret.is_none());
        assert!(!serde_json::to_string(&tokens).unwrap().contains("client_secret"));
        tokens.client_secret = Some("gui-secret".into());
        let roundtrip: ZohoTokens = serde_json::from_slice(&serde_json::to_vec(&tokens).unwrap()).unwrap();
        assert_eq!(roundtrip.client_secret.as_deref(), Some("gui-secret"));
    }

    #[test]
    fn inbox_ids_keep_precision_as_numbers_and_strings() {
        let page: Envelope<Vec<InboxMessage>> = serde_json::from_str(
            r#"{"status":{"code":200},"data":[
                {"messageId":1711540357880100001,"status":"read"},
                {"messageId":"1711540357880100002","status":"unread"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(page.data[0].message_id, 1711540357880100001);
        assert_eq!(page.data[1].message_id, 1711540357880100002);
    }
}
