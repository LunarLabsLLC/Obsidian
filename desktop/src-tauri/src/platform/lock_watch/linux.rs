use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use futures_util::{StreamExt, stream};
use tauri::AppHandle;
use zbus::{
    Connection, MatchRule, MessageStream, ObjectPath, OwnedObjectPath, OwnedVariant,
    message::{Body, Type},
};

use super::{Registration, Watchers};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";

#[derive(Clone, Copy)]
enum Watch {
    Flag,
    Bodyless,
    LockedHint,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Desktop,
    Sleep,
    Session,
}

struct Source {
    scope: Scope,
    interface: &'static str,
    member: &'static str,
    watch: Watch,
}

const SOURCES: [Source; 8] = [
    Source {
        scope: Scope::Desktop,
        interface: "org.freedesktop.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Desktop,
        interface: "org.gnome.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Desktop,
        interface: "org.cinnamon.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Desktop,
        interface: "org.mate.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Desktop,
        interface: "org.xfce.ScreenSaver",
        member: "ActiveChanged",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Sleep,
        interface: MANAGER,
        member: "PrepareForSleep",
        watch: Watch::Flag,
    },
    Source {
        scope: Scope::Session,
        interface: SESSION,
        member: "Lock",
        watch: Watch::Bodyless,
    },
    Source {
        scope: Scope::Session,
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

async fn subscribe(
    connection: &Connection,
    source: &Source,
    session: Option<&ObjectPath<'_>>,
) -> zbus::Result<MessageStream> {
    let mut rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(source.interface)
        .member(source.member);
    if matches!(source.watch, Watch::LockedHint) {
        rule = rule.arg(0, SESSION);
    }
    if let Some(session) = session {
        rule = rule.path(session.clone());
    }
    MessageStream::for_match_rule(rule.build()?, connection, None).await
}

async fn watch(
    connection: &Connection,
    sources: impl Iterator<Item = &'static Source>,
    session: Option<&ObjectPath<'_>>,
    registered: impl FnOnce(),
    on_lock: impl Fn(),
) -> zbus::Result<()> {
    let mut streams = Vec::new();
    for source in sources {
        let stream = subscribe(connection, source, session).await?;
        streams.push(stream.map(move |message| (source.watch, message)));
    }
    registered();
    let mut messages = stream::select_all(streams);
    while let Some((watch, message)) = messages.next().await {
        if locks(watch, &message?.body()) {
            on_lock();
        }
    }
    Ok(())
}

fn scope(scope: Scope) -> impl Iterator<Item = &'static Source> {
    SOURCES.iter().filter(move |source| source.scope == scope)
}

async fn current_session(connection: &Connection) -> Option<OwnedObjectPath> {
    let session: OwnedObjectPath = connection
        .call_method(
            Some(LOGIND),
            "/org/freedesktop/login1",
            Some(MANAGER),
            "GetSession",
            &"auto",
        )
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()?;
    let session_type: OwnedVariant = connection
        .call_method(
            Some(LOGIND),
            &*session,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(SESSION, "Type"),
        )
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()?;
    let session_type = String::try_from(session_type).ok()?;
    matches!(session_type.as_str(), "x11" | "mir" | "wayland").then_some(session)
}

async fn logind_running(connection: &Connection) -> bool {
    let reply = connection
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &LOGIND,
        )
        .await;
    reply.is_ok_and(|reply| reply.body().deserialize().unwrap_or(false))
}

fn report(
    watchers: &Mutex<Watchers>,
    capability: fn(&mut Watchers) -> &mut Registration,
    change: impl FnOnce(Registration) -> Registration,
) {
    let mut watchers = watchers.lock().unwrap_or_else(PoisonError::into_inner);
    let registration = capability(&mut watchers);
    *registration = change(*registration);
}

async fn watch_logind(
    connection: &Connection,
    watchers: &Mutex<Watchers>,
    on_lock: impl Fn() + Clone,
) {
    let suspend: fn(&mut Watchers) -> &mut Registration = |watchers| &mut watchers.suspend;
    let session_lock: fn(&mut Watchers) -> &mut Registration =
        |watchers| &mut watchers.session_lock;
    let sleep = async {
        let running = logind_running(connection).await;
        let registered = || {
            report(watchers, suspend, |_| {
                if running {
                    Registration::Registered
                } else {
                    Registration::Unavailable
                }
            })
        };
        let _ = watch(
            connection,
            scope(Scope::Sleep),
            None,
            registered,
            on_lock.clone(),
        )
        .await;
        report(watchers, suspend, Registration::ended);
    };
    let lock = async {
        let session = current_session(connection).await;
        let verified = session.is_some();
        let registered = || {
            if verified {
                report(watchers, session_lock, |_| Registration::Registered);
            }
        };
        let _ = watch(
            connection,
            scope(Scope::Session),
            session.as_deref(),
            registered,
            on_lock.clone(),
        )
        .await;
        if verified {
            report(watchers, session_lock, Registration::ended);
        }
    };
    futures_util::join!(sleep, lock);
}

pub fn start(app: &AppHandle, on_lock: fn(&AppHandle)) {
    let app = app.clone();
    let lock = move || on_lock(&app);
    for source in scope(Scope::Desktop) {
        let lock = lock.clone();
        tauri::async_runtime::spawn(async move {
            if let Ok(connection) = Connection::session().await {
                let _ = watch(&connection, std::iter::once(source), None, || (), lock).await;
            }
        });
    }
    tauri::async_runtime::spawn(async move {
        match Connection::system().await {
            Ok(connection) => watch_logind(&connection, &super::WATCHERS, lock).await,
            Err(_) => report(
                &super::WATCHERS,
                |watchers| &mut watchers.suspend,
                |_| Registration::Unavailable,
            ),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::time::timeout;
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
                source.scope == Scope::Desktop
                    && source.interface == interface
                    && source.member == "ActiveChanged"
                    && matches!(source.watch, Watch::Flag)
            }));
        }

        let bus = Bus::start();
        tauri::async_runtime::block_on(async {
            timeout(Duration::from_secs(10), check_sources(&bus.address))
                .await
                .expect("lock watcher signals")
        });
    }

    struct Bus {
        daemon: Child,
        address: String,
    }

    impl Bus {
        fn start() -> Self {
            let mut daemon = Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address"])
                .stdout(Stdio::piped())
                .spawn()
                .expect("dbus-daemon");
            let mut address = String::new();
            BufReader::new(daemon.stdout.take().unwrap())
                .read_line(&mut address)
                .unwrap();
            let address = address.trim().to_owned();
            Self { daemon, address }
        }

        async fn connect(&self) -> Connection {
            zbus::connection::Builder::address(self.address.as_str())
                .build()
                .await
                .unwrap()
        }

        fn stop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            self.stop();
        }
    }

    const CURRENT: &str = "/org/freedesktop/login1/session/_31";
    const FOREIGN: &str = "/org/freedesktop/login1/session/_32";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Logind {
        Session,
        TextSession,
        NoSession,
        Absent,
    }

    struct Outcome {
        registered: Watchers,
        foreign: usize,
        current_lock: usize,
        current_hint: usize,
        sleep: usize,
        ended: Watchers,
    }

    async fn answer(logind: Connection, mut calls: MessageStream, mode: Logind) {
        while let Some(Ok(call)) = calls.next().await {
            let header = call.header();
            if header.message_type() != Type::MethodCall {
                continue;
            }
            let _ = match header.member().map(|member| member.as_str()) {
                Some("GetSession") => {
                    assert_eq!(call.body().deserialize::<String>().unwrap(), "auto");
                    if mode == Logind::NoSession {
                        logind
                            .reply_error(
                                &header,
                                "org.freedesktop.login1.NoSessionForPID",
                                &"Caller does not belong to any known session.",
                            )
                            .await
                    } else {
                        logind
                            .reply(&header, &ObjectPath::try_from(CURRENT).unwrap())
                            .await
                    }
                }
                Some("Get") => {
                    assert_eq!(header.path().unwrap().as_str(), CURRENT);
                    assert_eq!(
                        call.body().deserialize::<(String, String)>().unwrap(),
                        (SESSION.to_owned(), "Type".to_owned())
                    );
                    let session_type = if mode == Logind::TextSession {
                        "tty"
                    } else {
                        "wayland"
                    };
                    logind.reply(&header, &Variant::from(session_type)).await
                }
                _ => continue,
            };
        }
    }

    async fn emit_lock(emitter: &Connection, path: &str) {
        emitter
            .emit_signal(None::<()>, path, SESSION, "Lock", &())
            .await
            .unwrap();
    }

    async fn emit_hint(emitter: &Connection, path: &str, hint: bool) {
        let body = (
            SESSION.to_owned(),
            HashMap::from([("LockedHint".to_owned(), Variant::Bool(hint))]),
            Vec::<String>::new(),
        );
        emitter
            .emit_signal(
                None::<()>,
                path,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &body,
            )
            .await
            .unwrap();
    }

    async fn settled(locked: &AtomicUsize) -> usize {
        let before = locked.load(Ordering::SeqCst);
        let mut seen = before;
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let now = locked.load(Ordering::SeqCst);
            if now == seen {
                return now - before;
            }
            seen = now;
        }
    }

    fn snapshot(watchers: &Mutex<Watchers>) -> Watchers {
        *watchers.lock().unwrap()
    }

    async fn exercise(mode: Logind) -> Outcome {
        let mut bus = Bus::start();
        let emitter = bus.connect().await;
        if mode != Logind::Absent {
            emitter.request_name(LOGIND).await.unwrap();
            let calls = MessageStream::from(&emitter);
            tauri::async_runtime::spawn(answer(emitter.clone(), calls, mode));
        }
        let client = bus.connect().await;
        let watchers = Mutex::new(Watchers {
            session_lock: Registration::Unknown,
            suspend: Registration::Unknown,
        });
        let locked = Arc::new(AtomicUsize::new(0));
        let counter = locked.clone();
        let watching = watch_logind(&client, &watchers, move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let driving = async {
            while snapshot(&watchers).suspend == Registration::Unknown {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            while locked.load(Ordering::SeqCst) == 0 {
                emit_lock(&emitter, CURRENT).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            settled(&locked).await;
            let registered = snapshot(&watchers);
            emit_lock(&emitter, FOREIGN).await;
            emit_hint(&emitter, FOREIGN, true).await;
            let foreign = settled(&locked).await;
            emit_lock(&emitter, CURRENT).await;
            let current_lock = settled(&locked).await;
            emit_hint(&emitter, CURRENT, false).await;
            emit_hint(&emitter, CURRENT, true).await;
            let current_hint = settled(&locked).await;
            for flag in [false, true] {
                emitter
                    .emit_signal(
                        None::<()>,
                        "/org/freedesktop/login1",
                        MANAGER,
                        "PrepareForSleep",
                        &flag,
                    )
                    .await
                    .unwrap();
            }
            let sleep = settled(&locked).await;
            bus.stop();
            (registered, foreign, current_lock, current_hint, sleep)
        };
        let ((), (registered, foreign, current_lock, current_hint, sleep)) =
            timeout(Duration::from_secs(30), async {
                futures_util::join!(watching, driving)
            })
            .await
            .expect("logind scenario finishes and watchers stop when the bus closes");
        Outcome {
            registered,
            foreign,
            current_lock,
            current_hint,
            sleep,
            ended: snapshot(&watchers),
        }
    }

    fn watchers(session_lock: Registration, suspend: Registration) -> Watchers {
        Watchers {
            session_lock,
            suspend,
        }
    }

    #[test]
    fn a_verified_session_ignores_other_sessions_and_reports_registration() {
        let outcome = tauri::async_runtime::block_on(exercise(Logind::Session));
        assert_eq!(outcome.foreign, 0);
        assert_eq!(outcome.current_lock, 1);
        assert_eq!(outcome.current_hint, 1);
        assert_eq!(outcome.sleep, 1);
        assert_eq!(
            outcome.registered,
            watchers(Registration::Registered, Registration::Registered)
        );
        assert_eq!(
            outcome.ended,
            watchers(Registration::Unregistered, Registration::Unregistered)
        );
    }

    #[test]
    fn unknown_and_text_sessions_keep_locking_without_claiming_registration() {
        for mode in [Logind::NoSession, Logind::TextSession] {
            let outcome = tauri::async_runtime::block_on(exercise(mode));
            assert_eq!(outcome.foreign, 2);
            assert_eq!(outcome.current_lock, 1);
            assert_eq!(outcome.current_hint, 1);
            assert_eq!(outcome.sleep, 1);
            assert_eq!(
                outcome.registered,
                watchers(Registration::Unknown, Registration::Registered)
            );
            assert_eq!(
                outcome.ended,
                watchers(Registration::Unknown, Registration::Unregistered)
            );
        }
    }

    #[test]
    fn without_logind_sleep_is_unavailable_and_session_signals_still_lock() {
        let outcome = tauri::async_runtime::block_on(exercise(Logind::Absent));
        assert_eq!(outcome.foreign, 2);
        assert_eq!(outcome.current_lock, 1);
        assert_eq!(outcome.current_hint, 1);
        assert_eq!(outcome.sleep, 1);
        assert_eq!(
            outcome.registered,
            watchers(Registration::Unknown, Registration::Unavailable)
        );
        assert_eq!(
            outcome.ended,
            watchers(Registration::Unknown, Registration::Unavailable)
        );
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
            let mut stream = subscribe(&receiver, source, None).await.unwrap();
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
