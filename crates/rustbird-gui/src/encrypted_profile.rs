// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Single-mailbox GUI for the encrypted store. This entry point never
//! constructs the regular app, its Maildir index, or its MCP server.

#[cfg(target_os = "linux")]
mod screen_lock;

use gpui::{
    div, prelude::FluentBuilder, px, App, AppContext, Context, Entity, InteractiveElement,
    IntoElement, ParentElement, Render, StatefulInteractiveElement, Styled, Subscription, Task,
    TaskExt, Window,
};
use gpui_kit::component::{
    button::{Button, ButtonVariants},
    input::{Input, InputContentType, InputEvent, InputState, Textarea, TextareaState},
    ActiveTheme, Disableable, TitleBar,
};
use rustbird_app::{encrypted_zoho, AppError, AppResult};
use rustbird_core::{
    format_addresses, Account, ComposeMessage, MailAddress, Message, MessageMeta, FOLDER_DRAFTS,
    FOLDER_INBOX, FOLDER_SENT,
};
use rustbird_store::encrypted::EncryptedMailStore;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::{borrow::Cow, path::PathBuf};
use zeroize::Zeroizing;

const PAGE: usize = 100;

pub(super) fn run(path: PathBuf, import: Option<PathBuf>) {
    gpui_kit::application()
        .with_assets(super::AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            super::install_brand_theme(cx);
            gpui_kit::component::theme::Theme::change(cx.window_appearance(), None, cx);
            gpui_kit::open_window(super::main_window_options(cx), cx, move |_, cx| {
                cx.new(|cx| Vault::new(path, import, cx))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}

struct Session {
    store: EncryptedMailStore,
    account: Option<Account>,
    folder: String,
    rows: Vec<MessageMeta>,
    selected: Option<Message>,
}

impl Session {
    fn new(store: EncryptedMailStore) -> AppResult<Self> {
        let account = encrypted_zoho::existing_account(&store)?;
        let rows = store.list_messages(FOLDER_INBOX)?;
        Ok(Self {
            store,
            account,
            folder: FOLDER_INBOX.into(),
            rows,
            selected: None,
        })
    }

    fn refresh(&mut self) -> AppResult<()> {
        self.rows = self.store.list_messages(&self.folder)?;
        Ok(())
    }
}

struct PasswordForm {
    password: Entity<InputState>,
    confirm: Option<Entity<InputState>>,
    create: bool,
    _submit: Subscription,
}

struct ZohoForm {
    email: Entity<InputState>,
    client_id: Entity<InputState>,
    secret: Entity<InputState>,
    code: Entity<InputState>,
}

struct ComposeForm {
    draft: Option<String>,
    to: Entity<InputState>,
    subject: Entity<InputState>,
    body: Entity<TextareaState>,
}

struct Vault {
    path: PathBuf,
    import: Option<PathBuf>,
    password: Option<PasswordForm>,
    session: Option<Session>,
    unlocked: bool,
    job: Option<Task<()>>,
    cancelled: Arc<AtomicBool>,
    search: Option<Entity<InputState>>,
    zoho: Option<ZohoForm>,
    compose: Option<ComposeForm>,
    page: usize,
    status: String,
    #[cfg(target_os = "linux")]
    screen_locked: [bool; 2],
    #[cfg(target_os = "linux")]
    screen_available: [bool; 2],
    #[cfg(target_os = "linux")]
    _watchers: [Task<()>; 2],
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

impl Vault {
    fn new(path: PathBuf, import: Option<PathBuf>, _cx: &mut Context<Self>) -> Self {
        Self {
            path,
            import,
            password: None,
            session: None,
            unlocked: false,
            job: None,
            cancelled: Arc::default(),
            search: None,
            zoho: None,
            compose: None,
            page: 0,
            status: String::new(),
            #[cfg(target_os = "linux")]
            screen_locked: [false; 2],
            #[cfg(target_os = "linux")]
            screen_available: [false; 2],
            #[cfg(target_os = "linux")]
            _watchers: [screen_lock::watch(_cx, 0), screen_lock::watch(_cx, 1)],
        }
    }

    fn lock(&mut self, status: &str, cx: &mut Context<Self>) {
        self.cancelled.store(true, Ordering::Release);
        self.job = None;
        self.session = None;
        self.unlocked = false;
        self.password = None;
        self.search = None;
        self.zoho = None;
        self.compose = None;
        self.page = 0;
        self.status = status.into();
        cx.notify();
    }

    fn desktop_locked(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.screen_locked.iter().any(|locked| *locked);
        #[cfg(not(target_os = "linux"))]
        false
    }

    fn begin_unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.job.is_some() || self.desktop_locked() {
            return;
        }
        let create = match std::fs::symlink_metadata(&self.path) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => {
                self.status = error.to_string();
                cx.notify();
                return;
            }
        };
        let password = input(window, cx, "Profile password", "", true);
        let confirm = create.then(|| input(window, cx, "Confirm password", "", true));
        let submit = cx.subscribe_in(
            confirm.as_ref().unwrap_or(&password),
            window,
            |app, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    app.unlock(window, cx);
                }
            },
        );
        password.update(cx, |state, cx| state.focus(window, cx));
        self.password = Some(PasswordForm {
            password,
            confirm,
            create,
            _submit: submit,
        });
        self.status.clear();
        cx.notify();
    }

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.desktop_locked() || self.job.is_some() {
            return;
        }
        let Some(form) = self.password.as_ref() else {
            return;
        };
        let password = secret(&form.password, cx);
        if password.is_empty()
            || form
                .confirm
                .as_ref()
                .is_some_and(|confirm| &*secret(confirm, cx) != &*password)
        {
            self.status =
                "Enter a nonempty password and confirm it when creating a profile.".into();
            cx.notify();
            return;
        }
        let create = form.create;
        self.password = None;
        let path = self.path.clone();
        let import = self.import.clone();
        self.status = if create {
            "Creating profile…"
        } else {
            "Unlocking…"
        }
        .into();
        let work = cx.background_spawn(async move {
            let store = match (create, import) {
                (true, Some(source)) => {
                    encrypted_zoho::import_profile(&source, &path, password.as_bytes())
                }
                (true, None) => Ok(EncryptedMailStore::create(&path, password.as_bytes())?),
                (false, _) => Ok(EncryptedMailStore::open(&path, password.as_bytes())?),
            }?;
            drop(password);
            Session::new(store)
        });
        self.job = Some(cx.spawn_in(window, async move |this, cx| {
            let result = work.await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.job = None;
                if app.desktop_locked() {
                    return;
                }
                match result {
                    Ok(session) => {
                        app.session = Some(session);
                        app.unlocked = true;
                        app.search = Some(input(window, cx, "Search this folder", "", false));
                        app.status.clear();
                    }
                    Err(error) => app.status = format!("Profile stays locked: {error}"),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn work(
        &mut self,
        label: &str,
        close_compose: bool,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Session, &AtomicBool) -> AppResult<String> + Send + 'static,
    ) {
        let Some(mut session) = self.session.take() else {
            return;
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        self.cancelled = Arc::clone(&cancelled);
        self.status = label.into();
        let work = cx.background_spawn(async move {
            let result = if cancelled.load(Ordering::Acquire) {
                Ok(String::new())
            } else {
                action(&mut session, &cancelled)
            };
            (session, result)
        });
        self.job = Some(cx.spawn(async move |this, cx| {
            let (session, result) = work.await;
            let _ = this.update(cx, |app, cx| {
                app.job = None;
                app.session = Some(session);
                app.status = match result {
                    Ok(status) => {
                        if close_compose {
                            app.compose = None;
                            app.page = 0;
                        }
                        status
                    }
                    Err(error) => error.to_string(),
                };
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn show_folder(&mut self, folder: String, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(search) = &self.search {
            search.update(cx, |state, cx| state.set_value("", window, cx));
        }
        self.page = 0;
        self.work("Loading folder…", false, cx, move |session, _| {
            let rows = session.store.list_messages(&folder)?;
            session.folder = folder;
            session.rows = rows;
            session.selected = None;
            Ok(String::new())
        });
    }

    fn search(&mut self, cx: &mut Context<Self>) {
        let Some(search) = &self.search else {
            return;
        };
        let query = search.read(cx).value().trim().to_lowercase();
        self.page = 0;
        self.work("Searching…", false, cx, move |session, cancelled| {
            let mut matches = Vec::new();
            for row in session.store.list_messages(&session.folder)? {
                if cancelled.load(Ordering::Acquire) {
                    return Ok(String::new());
                }
                if query.is_empty()
                    || [&row.subject, &row.from, &row.to]
                        .iter()
                        .any(|text| text.to_lowercase().contains(&query))
                    || {
                        let mail = session.store.read_message(&session.folder, &row.id)?;
                        visible_body(&mail).to_lowercase().contains(&query)
                    }
                {
                    matches.push(row);
                }
            }
            session.selected = None;
            let status = format!("{} messages", matches.len());
            session.rows = matches;
            Ok(status)
        });
    }

    fn show_zoho(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let account = self
            .session
            .as_ref()
            .and_then(|session| session.account.as_ref());
        self.compose = None;
        self.zoho = Some(ZohoForm {
            email: input(
                window,
                cx,
                "Zoho mailbox (optional)",
                account.map_or("", |a| &a.email),
                false,
            ),
            client_id: input(
                window,
                cx,
                "Client ID",
                account
                    .and_then(|a| a.zoho.as_ref())
                    .map_or("", |z| &z.client_id),
                false,
            ),
            secret: input(window, cx, "Client Secret", "", true),
            code: input(window, cx, "Authorization code", "", true),
        });
        self.status.clear();
        cx.notify();
    }

    fn connect(&mut self, cx: &mut Context<Self>) {
        let Some(form) = self.zoho.take() else {
            return;
        };
        let email = form.email.read(cx).value().to_string();
        let client_id = form.client_id.read(cx).value().trim().to_string();
        let client_secret = secret(&form.secret, cx);
        let code = secret(&form.code, cx);
        self.work("Connecting to Zoho…", false, cx, move |session, _| {
            session.account = Some(encrypted_zoho::provision_account(
                &mut session.store,
                Some(&email),
                None,
                &client_id,
                client_secret.trim(),
                code.trim(),
            )?);
            Ok("Zoho connected".into())
        });
    }

    fn compose(&mut self, edit_draft: bool, window: &mut Window, cx: &mut Context<Self>) {
        let draft = self
            .session
            .as_ref()
            .and_then(|session| session.selected.as_ref())
            .filter(|mail| edit_draft && mail.folder == FOLDER_DRAFTS);
        if draft.is_some_and(|mail| !mail.attachments.is_empty() || mail.html_body.is_some()) {
            self.status =
                "Only plain-text drafts without attachments can be edited in this mode.".into();
            cx.notify();
            return;
        }
        self.zoho = None;
        self.compose = Some(ComposeForm {
            draft: draft.map(|mail| mail.id.clone()),
            to: input(
                window,
                cx,
                "To",
                &draft.map_or_else(String::new, |mail| format_addresses(&mail.to)),
                false,
            ),
            subject: input(
                window,
                cx,
                "Subject",
                draft.map_or("", |mail| &mail.subject),
                false,
            ),
            body: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .placeholder("Message")
                    .default_value(draft.map_or("", |mail| mail.text_body.as_str()).to_string())
                    .soft_wrap(true)
            }),
        });
        self.status.clear();
        cx.notify();
    }

    fn deliver(&mut self, send: bool, cx: &mut Context<Self>) {
        let (Some(form), Some(session)) = (&self.compose, &self.session) else {
            return;
        };
        let Some(account) = &session.account else {
            return;
        };
        let message = ComposeMessage {
            from: MailAddress {
                email: account.email.clone(),
                name: Some(account.name.clone()),
            },
            to: rustbird_mime::parse_address_list(&form.to.read(cx).value()),
            subject: form.subject.read(cx).value().to_string(),
            text_body: form.body.read(cx).value().to_string(),
            ..Default::default()
        };
        if send && message.to.is_empty() {
            self.status = "Enter at least one recipient.".into();
            cx.notify();
            return;
        }
        let draft = form.draft.clone();
        self.work(
            if send {
                "Sending…"
            } else {
                "Saving draft…"
            },
            true,
            cx,
            move |session, _| {
                let raw = Zeroizing::new(rustbird_mime::build_message(&message));
                if !send {
                    let draft = session.store.save_draft(draft.as_deref(), &raw)?;
                    session.folder = FOLDER_DRAFTS.into();
                    session.selected = session.store.read_message(FOLDER_DRAFTS, &draft).ok();
                    return Ok(match session.refresh() {
                        Ok(()) => "Draft saved".into(),
                        Err(error) => format!("Draft saved; cannot reload folder: {error}"),
                    });
                }
                let sent = encrypted_zoho::send_message(&mut session.store, &message, &raw)?;
                let mut status = sent.server_reply;
                if sent.sent_key.is_some() {
                    if let Some(draft) = draft {
                        if let Err(error) = session.store.remove_draft(&draft) {
                            status = format!("{status}; draft cleanup failed: {error}");
                        }
                    }
                }
                session.selected = None;
                if let Err(error) = session.refresh() {
                    status = format!("{status}; cannot reload folder: {error}");
                }
                Ok(status)
            },
        );
    }
}

impl Render for Vault {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(TitleBar::new().child("Rustbird · Encrypted profile").when(
                super::profile_picker::managed(),
                |bar| {
                    bar.child(
                        Button::new("vault-exit-profile")
                            .label("Close profile")
                            .disabled(self.job.is_some() || self.compose.is_some())
                            .on_click(|_, _, cx| cx.quit()),
                    )
                },
            ))
            .child(if self.unlocked {
                self.render_unlocked(cx).into_any_element()
            } else {
                self.render_locked(cx).into_any_element()
            })
            .child(div().px_4().py_2().child(self.status.clone()))
    }
}

impl Vault {
    fn render_locked(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let content = if let Some(form) = &self.password {
            let label = match (form.create, self.import.is_some()) {
                (true, true) => "Copy and encrypt profile",
                (true, false) => "Create encrypted profile",
                (false, _) => "Unlock profile",
            };
            div()
                .flex()
                .flex_col()
                .gap_3()
                .w(px(370.))
                .child(password_input(&form.password))
                .when_some(form.confirm.as_ref(), |view, confirm| {
                    view.child(password_input(confirm))
                })
                .child(
                    Button::new("vault-unlock")
                        .primary()
                        .label(label)
                        .on_click(cx.listener(|app, _, window, cx| app.unlock(window, cx))),
                )
                .child(
                    Button::new("vault-cancel")
                        .label("Cancel")
                        .on_click(cx.listener(|app, _, _, cx| app.lock("", cx))),
                )
        } else {
            div().child(
                Button::new("vault-locked")
                    .label("🔒  Encrypted profile")
                    .disabled(self.job.is_some() || self.desktop_locked())
                    .on_click(cx.listener(|app, _, window, cx| app.begin_unlock(window, cx))),
            )
        };
        div()
            .flex_1()
            .flex()
            .flex_col()
            .justify_center()
            .items_center()
            .gap_3()
            .child(content)
            .child(self.path.display().to_string())
    }

    fn render_unlocked(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut toolbar = div().flex().items_center().gap_2().child(
            Button::new("vault-lock")
                .label("🔒 Lock")
                .on_click(cx.listener(|app, _, _, cx| app.lock("Profile locked", cx))),
        );
        #[cfg(target_os = "linux")]
        if !self.screen_available.iter().any(|available| *available) {
            toolbar = toolbar.child("Desktop lock detection unavailable");
        }
        let mut body = div().flex_1().min_h_0().min_w_0();
        if let Some(session) = &self.session {
            let has_account = session.account.is_some();
            toolbar = toolbar
                .child(
                    Button::new("vault-sync")
                        .label("Get messages")
                        .disabled(!has_account)
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.page = 0;
                            app.work("Syncing Zoho…", false, cx, |session, cancelled| {
                                let added = encrypted_zoho::sync_inbox(&mut session.store, || {
                                    cancelled.load(Ordering::Acquire)
                                })?;
                                session.refresh()?;
                                Ok(format!("{added} new messages"))
                            });
                        })),
                )
                .child(
                    Button::new("vault-compose")
                        .label("New message")
                        .disabled(!has_account)
                        .on_click(cx.listener(|app, _, window, cx| app.compose(false, window, cx))),
                )
                .child(
                    Button::new("vault-zoho")
                        .label(if has_account {
                            "Reconnect Zoho"
                        } else {
                            "Add Zoho account"
                        })
                        .on_click(cx.listener(|app, _, window, cx| app.show_zoho(window, cx))),
                );
            if let Some(account) = &session.account {
                toolbar = toolbar.child(account.email.clone());
            }
            body = body.child(if let Some(form) = &self.zoho {
                self.render_zoho(form, cx).into_any_element()
            } else if let Some(form) = &self.compose {
                self.render_compose(form, cx).into_any_element()
            } else {
                self.render_mail(session, cx).into_any_element()
            });
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .p_4()
            .child(toolbar)
            .child(body)
    }

    fn render_zoho(&self, form: &ZohoForm, cx: &mut Context<Self>) -> impl IntoElement {
        div().flex().flex_col().max_w(px(620.)).gap_3()
            .child("Zoho Mail · US data center")
            .child("In Zoho API Console, use a Self Client and generate a fresh authorization code with these scopes:")
            .child(rustbird_proto::zoho::SELF_CLIENT_SCOPES)
            .child(Button::new("vault-zoho-console").label("Open Zoho API Console")
                .on_click(|_, _, cx| cx.open_url("https://api-console.zoho.com/")))
            .child(Input::new(&form.email))
            .child(Input::new(&form.client_id))
            .child(password_input(&form.secret))
            .child(password_input(&form.code))
            .child(Button::new("vault-zoho-connect").primary().label("Connect")
                .on_click(cx.listener(|app, _, _, cx| app.connect(cx))))
            .child(Button::new("vault-zoho-cancel").label("Cancel")
                .on_click(cx.listener(|app, _, _, cx| { app.zoho = None; cx.notify(); })))
    }

    fn render_compose(&self, form: &ComposeForm, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .max_w(px(760.))
            .gap_3()
            .child(Input::new(&form.to))
            .child(Input::new(&form.subject))
            .child(Textarea::new(&form.body).h(px(280.)))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("vault-send")
                            .primary()
                            .label("Send")
                            .on_click(cx.listener(|app, _, _, cx| app.deliver(true, cx))),
                    )
                    .child(
                        Button::new("vault-draft")
                            .label("Save draft")
                            .on_click(cx.listener(|app, _, _, cx| app.deliver(false, cx))),
                    )
                    .child(Button::new("vault-compose-close").label("Close").on_click(
                        cx.listener(|app, _, _, cx| {
                            app.compose = None;
                            cx.notify();
                        }),
                    )),
            )
    }

    fn render_mail(&self, session: &Session, cx: &mut Context<Self>) -> impl IntoElement {
        let mut folders = session.store.list_folders().unwrap_or_default();
        for standard in [FOLDER_INBOX, FOLDER_DRAFTS, FOLDER_SENT] {
            folders.retain(|folder| folder != standard);
        }
        folders.splice(
            0..0,
            [FOLDER_INBOX, FOLDER_DRAFTS, FOLDER_SENT].map(str::to_string),
        );
        let offset = self.page * PAGE;
        let rows = session.rows.iter().skip(offset).take(PAGE).map(|row| {
            let id = row.id.clone();
            let subject = if row.subject.is_empty() {
                "(no subject)"
            } else {
                &row.subject
            };
            Button::new(format!("vault-message-{id}"))
                .label(format!("{} — {subject}", row.sender_label()))
                .on_click(cx.listener(move |app, _, _, cx| {
                    let id = id.clone();
                    app.work("Opening message…", false, cx, move |session, _| {
                        session.selected = Some(session.store.read_message(&session.folder, &id)?);
                        Ok(String::new())
                    });
                }))
        });
        let list = div()
            .id("vault-message-list")
            .flex()
            .flex_col()
            .gap_1()
            .min_h_0()
            .flex_1()
            .overflow_y_scroll()
            .children(rows);
        let panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .w(px(365.))
            .min_h_0()
            .flex_none()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .when_some(self.search.as_ref(), |view, search| {
                        view.child(Input::new(search))
                    })
                    .child(
                        Button::new("vault-search")
                            .label("Search")
                            .on_click(cx.listener(|app, _, _, cx| app.search(cx))),
                    ),
            )
            .child(list)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Button::new("vault-previous")
                            .label("Previous")
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.page = app.page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(format!("{} messages", session.rows.len()))
                    .child(
                        Button::new("vault-next")
                            .label("Next")
                            .disabled(offset + PAGE >= session.rows.len())
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.page += 1;
                                cx.notify();
                            })),
                    ),
            );
        let reader = div()
            .id("vault-reader")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_y_scroll()
            .when_some(session.selected.as_ref(), |view, mail| {
                view.child(div().text_lg().child(mail.subject.clone()))
                    .child(format!("From: {}", format_addresses(&mail.from)))
                    .child(format!("To: {}", format_addresses(&mail.to)))
                    .when(
                        mail.folder == FOLDER_DRAFTS && session.account.is_some(),
                        |view| {
                            view.child(
                                Button::new("vault-edit-draft")
                                    .label("Edit draft")
                                    .on_click(cx.listener(|app, _, window, cx| {
                                        app.compose(true, window, cx)
                                    })),
                            )
                        },
                    )
                    .child(div().mt_3().child(visible_body(mail).into_owned()))
                    .children(mail.attachments.iter().map(|attachment| {
                        div().mt_2().child(format!(
                            "Attachment: {}",
                            attachment.filename.as_deref().unwrap_or("(unnamed)")
                        ))
                    }))
            });
        div()
            .flex()
            .gap_4()
            .size_full()
            .child(
                div()
                    .id("vault-folders")
                    .flex()
                    .flex_col()
                    .w(px(140.))
                    .flex_none()
                    .overflow_y_scroll()
                    .children(folders.into_iter().map(|folder| {
                        Button::new(format!("vault-folder-{folder}"))
                            .label(folder.clone())
                            .disabled(folder == session.folder)
                            .on_click(cx.listener(move |app, _, window, cx| {
                                app.show_folder(folder.clone(), window, cx)
                            }))
                    })),
            )
            .child(panel)
            .child(reader)
    }
}

fn input(
    window: &mut Window,
    cx: &mut Context<Vault>,
    placeholder: &'static str,
    value: &str,
    masked: bool,
) -> Entity<InputState> {
    let state = cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .default_value(value.to_string())
    });
    if masked {
        state.update(cx, |state, cx| state.set_masked(true, window, cx));
    }
    state
}

fn secret(state: &Entity<InputState>, cx: &App) -> Zeroizing<String> {
    Zeroizing::new(state.read(cx).value().to_string())
}

fn password_input(state: &Entity<InputState>) -> Input {
    Input::new(state).content_type(InputContentType::Password)
}

fn visible_body(mail: &Message) -> Cow<'_, str> {
    use rustbird_mime::html::{decode_entities, for_each_visible, tokenize, Token};
    if !mail.text_body.trim().is_empty() {
        return Cow::Borrowed(&mail.text_body);
    }
    let Some(html) = &mail.html_body else {
        return Cow::Borrowed("");
    };
    let mut text = String::new();
    for_each_visible(&tokenize(html), |token| match token {
        Token::Text(segment) => text.push_str(&decode_entities(segment)),
        Token::Tag { name, closing, .. }
            if (name == "br"
                || (*closing && matches!(name.as_str(), "div" | "p" | "tr" | "li")))
                && !text.ends_with('\n') =>
        {
            text.push('\n');
        }
        _ => {}
    });
    Cow::Owned(text)
}
