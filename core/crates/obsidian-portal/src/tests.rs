use super::*;
use std::sync::Arc;
use tokio::task::JoinHandle;

const ACTION: &str = "fixture";
const DESCRIPTION: &str = "Synthetic test action";

struct FixtureParent {
    _release: oneshot::Sender<()>,
}

impl AsRef<str> for FixtureParent {
    fn as_ref(&self) -> &str {
        "wayland:fixture"
    }
}

struct Fake {
    connection: Connection,
    calls: MessageStream,
}

impl Fake {
    async fn start() -> Self {
        let connection = Connection::session().await.unwrap();
        let calls = MessageStream::from(&connection);
        connection.request_name(DESKTOP).await.unwrap();
        Self { connection, calls }
    }

    async fn call(&mut self, interface: &str, member: &str) -> Message {
        loop {
            let call = self.calls.next().await.unwrap().unwrap();
            if call.message_type() == Type::MethodCall {
                let header = call.header();
                assert_eq!(
                    header.destination().unwrap().as_str(),
                    self.connection.unique_name().unwrap().as_str()
                );
                assert_eq!(header.interface().unwrap().as_str(), interface);
                assert_eq!(header.member().unwrap().as_str(), member);
                return call;
            }
        }
    }

    async fn launch(&mut self, trigger: &str) -> Running {
        let (control, stop, mut saved, task, events) = start_worker();
        let register = self
            .call("org.freedesktop.host.portal.Registry", "Register")
            .await;
        let (app, options): (String, Results) = register.body().deserialize().unwrap();
        assert_eq!(app, APP_ID);
        assert!(options.is_empty());
        self.connection
            .reply(&register.header(), &())
            .await
            .unwrap();
        let create = self.call(SHORTCUTS, "CreateSession").await;
        let peer = create.header().sender().unwrap().as_str().to_owned();
        let (options,): (Results,) = create.body().deserialize().unwrap();
        let session_token = option(&options, "session_handle_token");
        let session = path(&peer, "session", &session_token);
        let request = path(&peer, "request", &option(&options, "handle_token"));
        self.respond(
            &peer,
            &request,
            0,
            HashMap::from([("session_handle", Variant::from(session.as_str()))]),
        )
        .await;
        self.connection
            .reply(&create.header(), &request)
            .await
            .unwrap();

        let list = self.call(SHORTCUTS, "ListShortcuts").await;
        let (listed, options): (OwnedObjectPath, Results) = list.body().deserialize().unwrap();
        assert_eq!(listed, session);
        let request = path(&peer, "request", &option(&options, "handle_token"));
        self.respond(&peer, &request, 0, shortcut_result(trigger))
            .await;
        self.connection
            .reply(&list.header(), &request)
            .await
            .unwrap();
        saved.changed().await.unwrap();
        let running = Running {
            control: Arc::new(control),
            stop,
            saved,
            task,
            events,
            peer,
            session,
        };
        assert_eq!(running.trigger(), trigger);
        running
    }

    async fn bind(
        &mut self,
        running: &Running,
    ) -> (
        JoinHandle<Result<(), Error>>,
        OwnedObjectPath,
        oneshot::Receiver<()>,
    ) {
        let control = Arc::clone(&running.control);
        let (release, mut released) = oneshot::channel();
        let parent = FixtureParent { _release: release };
        let bind = tokio::spawn(async move { control.bind_after_user_request(parent).await });
        let call = self.call(SHORTCUTS, "BindShortcuts").await;
        let (session, submitted, parent, options): (OwnedObjectPath, Shortcuts, String, Results) =
            call.body().deserialize().unwrap();
        assert_eq!(session, running.session);
        assert_eq!(parent, "wayland:fixture");
        assert_eq!(submitted.len(), 1);
        assert_eq!(submitted[0].0, ACTION);
        assert_eq!(submitted[0].1.len(), 1);
        assert_eq!(option(&submitted[0].1, "description"), DESCRIPTION);
        let request = path(&running.peer, "request", &option(&options, "handle_token"));
        self.connection
            .reply(&call.header(), &request)
            .await
            .unwrap();
        assert_eq!(
            released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        (bind, request, released)
    }

    async fn respond(
        &self,
        peer: &str,
        request: &OwnedObjectPath,
        code: u32,
        results: HashMap<&str, Variant<'_>>,
    ) {
        self.connection
            .emit_signal(Some(peer), request, REQUEST, "Response", &(code, results))
            .await
            .unwrap();
    }

    async fn close_call(&mut self, interface: &str, path: &OwnedObjectPath) -> Message {
        let call = self.call(interface, "Close").await;
        assert_eq!(call.header().path().unwrap().as_str(), path.as_str());
        call
    }

    async fn close(&mut self, interface: &str, path: &OwnedObjectPath) {
        let call = self.close_call(interface, path).await;
        self.connection.reply(&call.header(), &()).await.unwrap();
    }

    async fn no_calls(&mut self) {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                self.call(SHORTCUTS, "unexpected")
            )
            .await
            .is_err()
        );
    }
}

struct Running {
    control: Arc<Control>,
    stop: Stop,
    saved: watch::Receiver<Option<Shortcuts>>,
    task: JoinHandle<Result<(), Error>>,
    events: mpsc::UnboundedReceiver<Activation>,
    peer: String,
    session: OwnedObjectPath,
}

impl Running {
    fn trigger(&self) -> String {
        option(
            &self.saved.borrow().as_ref().unwrap()[0].1,
            "trigger_description",
        )
    }

    async fn signal(&self, from: &Connection, session: &OwnedObjectPath, id: &str, timestamp: u64) {
        from.emit_signal(
            Some(self.peer.as_str()),
            ROOT,
            SHORTCUTS,
            "Activated",
            &(
                session,
                id,
                timestamp,
                HashMap::from([("activation_token", Variant::from("fixture-token"))]),
            ),
        )
        .await
        .unwrap();
    }

    async fn no_activation(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(80), self.events.recv())
                .await
                .is_err()
        );
    }

    async fn retry_rejected(&self) {
        assert!(matches!(
            self.control.bind_after_user_request(String::new()).await,
            Err(Error::BindAlreadyAttempted)
        ));
    }

    async fn stop(self, fake: &mut Fake) {
        self.stop.end();
        fake.close(SESSION, &self.session).await;
        self.task.await.unwrap().unwrap();
    }
}

type SpawnedWorker = (
    Control,
    Stop,
    watch::Receiver<Option<Shortcuts>>,
    JoinHandle<Result<(), Error>>,
    mpsc::UnboundedReceiver<Activation>,
);

fn start_worker() -> SpawnedWorker {
    let (send, receive) = mpsc::unbounded_channel();
    let (control, stop, metadata, run) = worker(
        Action {
            id: ACTION.into(),
            description: DESCRIPTION.into(),
        },
        move |activation| {
            let _ = send.send(activation);
        },
    );
    (control, stop, metadata, tokio::spawn(run), receive)
}

fn option(options: &Results, key: &str) -> String {
    String::try_from(options[key].try_clone().unwrap()).unwrap()
}

fn path(peer: &str, kind: &str, token: &str) -> OwnedObjectPath {
    assert!(token.starts_with("obsidian_"));
    let sender = peer.trim_start_matches(':').replace('.', "_");
    OwnedObjectPath::try_from(format!("{ROOT}/{kind}/{sender}/{token}")).unwrap()
}

fn shortcut_result(trigger: &str) -> HashMap<&str, Variant<'_>> {
    HashMap::from([(
        "shortcuts",
        Variant::from(vec![(
            ACTION,
            HashMap::from([("trigger_description", Variant::from(trigger))]),
        )]),
    )])
}

fn private_bus(test: impl Future<Output = ()>) {
    assert_eq!(std::env::var("OBS87_PRIVATE_DBUS").as_deref(), Ok("1"));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), test)
                .await
                .unwrap();
        });
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn silent_launch_and_busy_owner_are_nonqueued() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let running = fake.launch("saved fixture trigger").await;
        let (_control, _stop, _metadata, busy, _) = start_worker();
        assert!(matches!(busy.await.unwrap(), Err(Error::Busy)));
        fake.no_calls().await;
        running.stop(&mut fake).await;
        fake.no_calls().await;
        fake.launch("saved fixture trigger")
            .await
            .stop(&mut fake)
            .await;
    });
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn explicit_bind_rejects_stale_and_invalid_activation() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let old = fake.launch("saved fixture trigger").await;
        let old_session = old.session.clone();
        old.stop(&mut fake).await;
        let mut running = fake.launch("saved fixture trigger").await;
        let (bind, request, released) = fake.bind(&running).await;

        running
            .signal(&fake.connection, &running.session, ACTION, 1)
            .await;
        fake.respond(
            &running.peer,
            &request,
            0,
            shortcut_result("bound fixture trigger"),
        )
        .await;
        bind.await.unwrap().unwrap();
        assert!(released.await.is_err());
        assert_eq!(running.trigger(), "bound fixture trigger");
        running.retry_rejected().await;

        let impostor = Connection::session().await.unwrap();
        running.signal(&impostor, &running.session, ACTION, 2).await;
        running
            .signal(&fake.connection, &old_session, ACTION, 3)
            .await;
        running
            .signal(&fake.connection, &running.session, "wrong", 4)
            .await;
        fake.connection
            .emit_signal(
                Some(running.peer.as_str()),
                ROOT,
                SHORTCUTS,
                "Activated",
                &(42_u32,),
            )
            .await
            .unwrap();
        running
            .signal(&fake.connection, &running.session, ACTION, 5)
            .await;
        let activation = running.events.recv().await.unwrap();
        assert_eq!(activation.timestamp, 5);
        assert_eq!(activation.token.as_deref(), Some("fixture-token"));
        running.no_activation().await;
        running.stop(&mut fake).await;
    });
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn cancellation_preserves_saved_metadata_and_requires_a_new_session() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let mut running = fake.launch("saved fixture trigger").await;
        let (bind, request, released) = fake.bind(&running).await;
        fake.respond(&running.peer, &request, 1, shortcut_result("discard this"))
            .await;
        assert!(matches!(bind.await.unwrap(), Err(Error::Cancelled)));
        assert!(released.await.is_err());
        running.retry_rejected().await;
        assert_eq!(running.trigger(), "saved fixture trigger");
        running
            .signal(&fake.connection, &running.session, ACTION, 1)
            .await;
        running.no_activation().await;
        running.stop(&mut fake).await;

        let mut running = fake.launch("saved fixture trigger").await;
        let (bind, request, mut released) = fake.bind(&running).await;
        bind.abort();
        assert!(bind.await.unwrap_err().is_cancelled());
        let close = fake.close_call(REQUEST, &request).await;
        assert_eq!(
            released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        fake.connection.reply(&close.header(), &()).await.unwrap();
        assert!(released.await.is_err());
        fake.respond(&running.peer, &request, 0, shortcut_result("late result"))
            .await;
        running
            .signal(&fake.connection, &running.session, ACTION, 2)
            .await;
        running.retry_rejected().await;
        assert_eq!(running.trigger(), "saved fixture trigger");
        running.no_activation().await;
        running.stop(&mut fake).await;
    });
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn owner_replacement_and_session_closed_end_activation() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let mut running = fake.launch("saved fixture trigger").await;
        fake.connection
            .emit_signal(
                Some(running.peer.as_str()),
                &running.session,
                SESSION,
                "Closed",
                &Results::new(),
            )
            .await
            .unwrap();
        let _ = running.signal_if_connected(&fake.connection).await;
        assert!(matches!(running.task.await, Ok(Err(Error::Ended))));
        assert!(running.events.try_recv().is_err());

        let mut running = fake.launch("saved fixture trigger").await;
        fake.connection.release_name(DESKTOP).await.unwrap();
        let replacement = Fake::start().await;
        let _ = running.signal_if_connected(&fake.connection).await;
        let _ = running.signal_if_connected(&replacement.connection).await;
        fake.close(SESSION, &running.session).await;
        assert!(matches!(running.task.await, Ok(Err(Error::Ended))));
        assert!(running.events.try_recv().is_err());
    });
}

impl Running {
    async fn signal_if_connected(&self, from: &Connection) -> zbus::Result<()> {
        from.emit_signal(
            Some(self.peer.as_str()),
            ROOT,
            SHORTCUTS,
            "Activated",
            &(&self.session, ACTION, 9_u64, Results::new()),
        )
        .await
    }
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn shutdown_closes_pending_request_then_releases_owner() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let mut running = fake.launch("saved fixture trigger").await;
        let (bind, request, mut released) = fake.bind(&running).await;
        running.stop.end();
        let close = fake.close_call(REQUEST, &request).await;
        assert_eq!(
            released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        fake.connection.reply(&close.header(), &()).await.unwrap();
        assert!(released.await.is_err());
        assert!(matches!(bind.await.unwrap(), Err(Error::Ended)));
        fake.close(SESSION, &running.session).await;
        running.task.await.unwrap().unwrap();
        assert!(running.events.try_recv().is_err());
        fake.launch("saved fixture trigger")
            .await
            .stop(&mut fake)
            .await;
    });
}

#[test]
#[ignore = "dbus-run-session -- env OBS87_PRIVATE_DBUS=1 cargo test -p obsidian-portal -- --ignored"]
fn shutdown_during_request_close_retains_parent_until_cleanup() {
    private_bus(async {
        let mut fake = Fake::start().await;
        let running = fake.launch("saved fixture trigger").await;
        let (bind, request, mut released) = fake.bind(&running).await;
        bind.abort();
        assert!(bind.await.unwrap_err().is_cancelled());
        let _interrupted_close = fake.close_call(REQUEST, &request).await;
        running.stop.end();
        let close = fake.close_call(REQUEST, &request).await;
        assert_eq!(
            released.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        fake.connection.reply(&close.header(), &()).await.unwrap();
        assert!(released.await.is_err());
        fake.close(SESSION, &running.session).await;
        running.task.await.unwrap().unwrap();
    });
}
