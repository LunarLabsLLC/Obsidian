use std::collections::HashMap;

use futures_util::StreamExt;
use tauri::AppHandle;
use zbus::{
    Connection, MatchRule, MessageStream, OwnedVariant,
    message::{Body, Type},
};

const SESSION: &str = "org.freedesktop.login1.Session";

#[derive(Clone, Copy)]
enum Watch {
    Flag,
    Bodyless,
    LockedHint,
}

struct Source {
    system: bool,
    interface: &'static str,
    member: &'static str,
    watch: Watch,
}

const SOURCES: [Source; 5] = [
    Source {
        system: false,
        interface: "org.freedesktop.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        system: false,
        interface: "org.gnome.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        system: true,
        interface: "org.freedesktop.login1.Manager",
        member: "PrepareForSleep",
        watch: Watch::Flag,
    },
    Source {
        system: true,
        interface: SESSION,
        member: "Lock",
        watch: Watch::Bodyless,
    },
    Source {
        system: true,
        interface: "org.freedesktop.DBus.Properties",
        member: "PropertiesChanged",
        watch: Watch::LockedHint,
    },
];

fn locks(watch: Watch, body: &Body) -> bool {
    match watch {
        Watch::Bodyless => true,
        Watch::Flag => body.deserialize::<bool>().unwrap_or(false),
        Watch::LockedHint => body
            .deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>()
            .ok()
            .filter(|(interface, ..)| interface == SESSION)
            .and_then(|(_, changed, _)| {
                changed
                    .get("LockedHint")
                    .and_then(|hint| bool::try_from(hint).ok())
            })
            .unwrap_or(false),
    }
}

async fn watch(
    connection: zbus::Result<Connection>,
    source: &Source,
    app: AppHandle,
    on_lock: fn(&AppHandle),
) -> zbus::Result<()> {
    let connection = connection?;
    let mut rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(source.interface)
        .member(source.member);
    if matches!(source.watch, Watch::LockedHint) {
        rule = rule.arg(0, SESSION);
    }
    let mut stream = MessageStream::for_match_rule(rule.build()?, &connection, None).await?;
    while let Some(message) = stream.next().await {
        if locks(source.watch, &message?.body()) {
            on_lock(&app);
        }
    }
    Ok(())
}

pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    for source in &SOURCES {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let connection = if source.system {
                Connection::system().await
            } else {
                Connection::session().await
            };
            let _ = watch(connection, source, app, on_lock).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Variant;
    use zbus::message::Message;

    fn signal<B: serde::Serialize + zbus::zvariant::DynamicType>(
        member: &str,
        body: &B,
    ) -> Message {
        Message::signal("/org/freedesktop/login1/session/self", SESSION, member)
            .build(body)
            .unwrap()
    }

    fn properties(interface: &str, changed: &[(&str, Variant<'_>)]) -> Message {
        let changed: HashMap<String, Variant<'_>> = changed
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect();
        signal(
            "PropertiesChanged",
            &(interface.to_owned(), changed, Vec::<String>::new()),
        )
    }

    #[test]
    fn a_bodyless_lock_signal_locks() {
        let message = Message::signal("/session", SESSION, "Lock")
            .build(&())
            .unwrap();
        assert!(locks(Watch::Bodyless, &message.body()));
    }

    #[test]
    fn a_screen_saver_flag_locks_only_when_it_became_active() {
        assert!(locks(Watch::Flag, &signal("ActiveChanged", &true).body()));
        assert!(!locks(Watch::Flag, &signal("ActiveChanged", &false).body()));
    }

    #[test]
    fn a_body_that_is_not_a_flag_does_not_lock() {
        assert!(!locks(Watch::Flag, &signal("ActiveChanged", &"yes").body()));
    }

    #[test]
    fn a_locked_hint_that_turned_on_locks() {
        let message = properties(SESSION, &[("LockedHint", Variant::Bool(true))]);
        assert!(locks(Watch::LockedHint, &message.body()));
    }

    #[test]
    fn a_locked_hint_that_turned_off_does_not_lock() {
        let message = properties(SESSION, &[("LockedHint", Variant::Bool(false))]);
        assert!(!locks(Watch::LockedHint, &message.body()));
    }

    #[test]
    fn another_session_property_does_not_lock() {
        let message = properties(SESSION, &[("IdleHint", Variant::Bool(true))]);
        assert!(!locks(Watch::LockedHint, &message.body()));
    }

    #[test]
    fn a_locked_hint_on_another_interface_does_not_lock() {
        let message = properties("org.example.Other", &[("LockedHint", Variant::Bool(true))]);
        assert!(!locks(Watch::LockedHint, &message.body()));
    }
}
