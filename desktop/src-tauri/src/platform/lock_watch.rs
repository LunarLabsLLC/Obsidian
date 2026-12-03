use tauri::AppHandle;

#[cfg(target_os = "linux")]
pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    use futures_util::StreamExt;
    use zbus::{Connection, MatchRule, MessageStream, message::Type};

    async fn watch(
        connection: zbus::Result<Connection>,
        interface: &'static str,
        member: &'static str,
        app: AppHandle,
        on_lock: fn(&AppHandle),
    ) -> zbus::Result<()> {
        let connection = connection?;
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .interface(interface)
            .member(member)
            .build()?;
        let mut stream = MessageStream::for_match_rule(rule, &connection, None).await?;
        while let Some(message) = stream.next().await {
            if message?.body().deserialize::<bool>().unwrap_or(false) {
                on_lock(&app);
            }
        }
        Ok(())
    }

    for (system, interface, member) in [
        (false, "org.freedesktop.ScreenSaver", "ActiveChanged"),
        (false, "org.gnome.ScreenSaver", "ActiveChanged"),
        (true, "org.freedesktop.login1.Manager", "PrepareForSleep"),
    ] {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let connection = if system {
                Connection::system().await
            } else {
                Connection::session().await
            };
            let _ = watch(connection, interface, member, app, on_lock).await;
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub fn start(_app: &AppHandle, _on_lock: fn(&AppHandle)) {}
