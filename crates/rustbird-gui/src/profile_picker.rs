// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use gpui::{
    div, prelude::FluentBuilder, px, AppContext, Context, Entity, InteractiveElement, IntoElement,
    ParentElement, Render, StatefulInteractiveElement, Styled, TaskExt, Window,
};
use gpui_kit::component::{
    button::{Button, ButtonVariants},
    input::{Input, InputState},
    switch::Switch,
    theme::Theme,
    ActiveTheme, Disableable, TitleBar,
};
use rustbird_app::local_profiles::{self, companion_path, LocalProfile};
use std::{path::PathBuf, process::Command, time::Duration};

const MANAGED_ENV: &str = "RUSTBIRD_PROFILE_PICKER_CHILD";

pub(super) fn managed() -> bool {
    std::env::var_os(MANAGED_ENV).is_some()
}

pub(super) fn run(legacy: PathBuf) {
    gpui_kit::application()
        .with_assets(super::AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            super::install_brand_theme(cx);
            Theme::change(cx.window_appearance(), None, cx);
            gpui_kit::open_window(super::main_window_options(cx), cx, move |window, cx| {
                cx.new(|cx| Picker::new(legacy, window, cx))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}

struct Picker {
    legacy: PathBuf,
    registry: PathBuf,
    profiles: Vec<LocalProfile>,
    name: Entity<InputState>,
    encrypt: bool,
    running: bool,
    status: String,
}

impl Picker {
    fn new(legacy: PathBuf, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut picker = Self {
            registry: companion_path(&legacy, ".profiles"),
            legacy,
            profiles: Vec::new(),
            name: cx.new(|cx| InputState::new(window, cx).placeholder("Profile name")),
            encrypt: false,
            running: false,
            status: String::new(),
        };
        if let Err(error) = picker.reload() {
            picker.status = error.to_string();
        }
        picker
    }

    fn reload(&mut self) -> std::io::Result<()> {
        let mut profiles = Vec::new();
        for (path, name, encrypted) in [
            (self.legacy.clone(), "Existing profile", false),
            (
                companion_path(&self.legacy, ".encrypted"),
                "Existing encrypted profile",
                true,
            ),
        ] {
            if path.is_dir() {
                profiles.push(LocalProfile {
                    name: name.into(),
                    path,
                    encrypted,
                });
            }
        }
        self.profiles = profiles;
        self.profiles.extend(local_profiles::list(&self.registry)?);
        Ok(())
    }

    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let name = self.name.read(cx).value();
        match local_profiles::create(&self.registry, &name, self.encrypt) {
            Ok(profile) => {
                self.name
                    .update(cx, |state, cx| state.set_value("", window, cx));
                self.open(profile.path, profile.name, profile.encrypted, cx);
                if let Err(error) = self.reload() {
                    self.status = error.to_string();
                }
            }
            Err(error) => self.status = error.to_string(),
        }
        cx.notify();
    }

    fn open(&mut self, path: PathBuf, name: String, encrypted: bool, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let flag = if encrypted {
            "--encrypted-profile"
        } else {
            "--profile"
        };
        let child = std::env::current_exe().and_then(|exe| {
            Command::new(exe)
                .arg(flag)
                .arg(path)
                .env(MANAGED_ENV, "1")
                .spawn()
        });
        let mut child = match child {
            Ok(child) => child,
            Err(error) => {
                self.status = format!("Could not open {name}: {error}");
                cx.notify();
                return;
            }
        };
        self.running = true;
        self.status = format!("{name} is open. Close it to switch profiles.");
        cx.spawn(async move |view, cx| {
            let result = loop {
                match child.try_wait() {
                    Ok(None) => {
                        cx.background_executor()
                            .timer(Duration::from_millis(250))
                            .await
                    }
                    result => break result,
                }
            };
            let _ = view.update(cx, |picker, cx| {
                picker.running = false;
                picker.status = match result {
                    Ok(Some(status)) if status.success() => String::new(),
                    Ok(Some(status)) if status.code() == Some(3) => {
                        format!("Could not lock {name}. It may already be open in another window.")
                    }
                    Ok(status) => format!("{name} closed unexpectedly: {status:?}"),
                    Err(error) => format!("Could not monitor {name}: {error}"),
                };
                cx.activate(true);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for Picker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let choices = self.profiles.iter().enumerate().map(|(index, profile)| {
            let path = profile.path.clone();
            let name = profile.name.clone();
            let encrypted = profile.encrypted;
            let label = if encrypted {
                format!("🔒  {name}")
            } else {
                name.clone()
            };
            Button::new(("local-profile", index))
                .label(label)
                .disabled(self.running)
                .on_click(cx.listener(move |picker, _, _, cx| {
                    picker.open(path.clone(), name.clone(), encrypted, cx);
                }))
        });
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(TitleBar::new().child("Rustbird · Profiles"))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .items_center()
                    .p_6()
                    .child(
                        div()
                            .w(px(440.))
                            .max_w_full()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(div().text_lg().child("Choose a profile"))
                            .child(
                                div()
                                    .id("local-profiles")
                                    .max_h(px(240.))
                                    .overflow_y_scroll()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .children(choices),
                            )
                            .child(div().text_lg().child("Create a profile"))
                            .child(Input::new(&self.name).disabled(self.running))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Switch::new("profile-encryption")
                                            .checked(self.encrypt)
                                            .disabled(self.running)
                                            .on_change(cx.listener(
                                                |picker, checked: &bool, _, cx| {
                                                    picker.encrypt = *checked;
                                                    cx.notify();
                                                },
                                            )),
                                    )
                                    .child("Encrypt local data"),
                            )
                            .when(self.encrypt, |d| {
                                d.child("Encrypted profiles in this preview support Zoho Mail.")
                            })
                            .child(
                                Button::new("create-profile")
                                    .primary()
                                    .label("Create profile")
                                    .disabled(self.running)
                                    .on_click(cx.listener(|picker, _, window, cx| {
                                        picker.create(window, cx)
                                    })),
                            )
                            .child(self.status.clone()),
                    ),
            )
    }
}
