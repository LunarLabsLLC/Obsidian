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

const SOURCES: [Source; 8] = [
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
        system: false,
        interface: "org.cinnamon.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        system: false,
        interface: "org.mate.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        system: false,
        interface: "org.xfce.ScreenSaver",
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

async fn subscribe(connection: &Connection, source: &Source) -> zbus::Result<MessageStream> {
    let mut rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(source.interface)
        .member(source.member);
    if matches!(source.watch, Watch::LockedHint) {
        rule = rule.arg(0, SESSION);
    }
    MessageStream::for_match_rule(rule.build()?, connection, None).await
}

async fn watch(
    connection: zbus::Result<Connection>,
    source: &Source,
    app: AppHandle,
    on_lock: fn(&AppHandle),
) -> zbus::Result<()> {
    let connection = connection?;
    let mut stream = subscribe(&connection, source).await?;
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
    fn every_source_matches_and_classifies_signals_on_a_bus() {
        for interface in [
            "org.cinnamon.ScreenSaver",
            "org.mate.ScreenSaver",
            "org.xfce.ScreenSaver",
        ] {
            assert!(SOURCES.iter().any(|source| {
                !source.system
                    && source.interface == interface
                    && source.member == "ActiveChanged"
                    && matches!(source.watch, Watch::Flag)
            }));
        }

        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        let mut daemon = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut address = String::new();
            let mut output = BufReader::new(daemon.stdout.take().unwrap());
            output.read_line(&mut address).unwrap();
            tauri::async_runtime::block_on(async {
                tokio::time::timeout(Duration::from_secs(10), check_sources(address.trim()))
                    .await
                    .expect("lock watcher signals")
            });
        }));
        let _ = daemon.kill();
        let _ = daemon.wait();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    async fn check_sources(address: &str) {
        let sender = zbus::connection::Builder::address(address)
            .build()
            .await
            .unwrap();
        let receiver = zbus::connection::Builder::address(address)
            .build()
            .await
            .unwrap();
        let path = "/org/freedesktop/login1/session/self";
        for source in &SOURCES {
            let mut stream = subscribe(&receiver, source).await.unwrap();
            match source.watch {
                Watch::Flag => {
                    for flag in [false, true] {
                        sender
                            .emit_signal(None::<()>, path, source.interface, source.member, &flag)
                            .await
                            .unwrap();
                        let message = stream.next().await.unwrap().unwrap();
                        assert_eq!(locks(source.watch, &message.body()), flag);
                    }
                }
                Watch::Bodyless => {
                    for member in ["Unlock", "Lock"] {
                        sender
                            .emit_signal(None::<()>, path, source.interface, member, &())
                            .await
                            .unwrap();
                    }
                    let message = stream.next().await.unwrap().unwrap();
                    assert_eq!(message.header().member().unwrap().as_str(), "Lock");
                    assert!(locks(source.watch, &message.body()));
                }
                Watch::LockedHint => {
                    for (interface, hint) in [
                        ("org.example.Other", true),
                        (SESSION, false),
                        (SESSION, true),
                    ] {
                        let body = (
                            interface.to_owned(),
                            HashMap::from([("LockedHint".to_owned(), Variant::Bool(hint))]),
                            Vec::<String>::new(),
                        );
                        sender
                            .emit_signal(None::<()>, path, source.interface, source.member, &body)
                            .await
                            .unwrap();
                    }
                    for hint in [false, true] {
                        let message = stream.next().await.unwrap().unwrap();
                        let (interface, ..) = message
                            .body()
                            .deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>()
                            .unwrap();
                        assert_eq!(interface, SESSION);
                        assert_eq!(locks(source.watch, &message.body()), hint);
                    }
                }
            }
        }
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
