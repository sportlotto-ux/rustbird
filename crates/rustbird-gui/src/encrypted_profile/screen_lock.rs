// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::Vault;
use futures_lite::StreamExt;
use gpui::{AsyncApp, Context, Task, WeakEntity};
use zbus::{zvariant::OwnedObjectPath, Connection, Proxy};

const LOGIN: &str = "org.freedesktop.login1";
const CINNAMON: &str = "org.cinnamon.ScreenSaver";

pub(super) fn watch(cx: &mut Context<Vault>, source: usize) -> Task<()> {
    cx.spawn(async move |view, cx| {
        if source == 0 {
            let _ = logind(&view, source, cx).await;
        } else {
            let _ = cinnamon(&view, source, cx).await;
        }
        let _ = view.update(cx, |app, cx| {
            let was_available = app.screen_available[source];
            app.screen_available[source] = false;
            app.screen_locked[source] = false;
            if was_available {
                app.lock("Profile locked: desktop lock monitor disconnected", cx);
            } else {
                cx.notify();
            }
        });
    })
}

fn update(view: &WeakEntity<Vault>, source: usize, locked: bool, cx: &mut AsyncApp) {
    let _ = view.update(cx, |app, cx| {
        app.screen_available[source] = true;
        app.screen_locked[source] = locked;
        if locked {
            app.lock("Profile locked by the desktop", cx);
        } else {
            cx.notify();
        }
    });
}

async fn logind(view: &WeakEntity<Vault>, source: usize, cx: &mut AsyncApp) -> zbus::Result<()> {
    let connection = Connection::system().await?;
    let manager = Proxy::new(
        &connection,
        LOGIN,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let session: OwnedObjectPath = match std::env::var("XDG_SESSION_ID") {
        Ok(id) if !id.is_empty() => manager.call("GetSession", &(id,)).await?,
        _ => {
            manager
                .call("GetSessionByPID", &(std::process::id(),))
                .await?
        }
    };
    let proxy = Proxy::new(
        &connection,
        LOGIN,
        session,
        "org.freedesktop.login1.Session",
    )
    .await?;
    let mut changes = proxy.receive_property_changed::<bool>("LockedHint").await;
    update(view, source, proxy.get_property("LockedHint").await?, cx);
    while let Some(change) = changes.next().await {
        update(view, source, change.get().await?, cx);
    }
    Ok(())
}

async fn cinnamon(view: &WeakEntity<Vault>, source: usize, cx: &mut AsyncApp) -> zbus::Result<()> {
    let connection = Connection::session().await?;
    let proxy = Proxy::new(&connection, CINNAMON, "/org/cinnamon/ScreenSaver", CINNAMON).await?;
    let mut changes = proxy.receive_signal("ActiveChanged").await?;
    update(view, source, proxy.call("GetActive", &()).await?, cx);
    while let Some(change) = changes.next().await {
        let (active,): (bool,) = change.body().deserialize()?;
        update(view, source, active, cx);
    }
    Ok(())
}
