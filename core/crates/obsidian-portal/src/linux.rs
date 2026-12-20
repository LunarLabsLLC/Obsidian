use std::{collections::HashMap, time::Duration};

use futures_util::StreamExt;
use serde::Serialize;
use tokio::sync::{mpsc, oneshot, watch};
use zbus::{
    Connection, DynamicType, MatchRule, Message, MessageStream, OwnedObjectPath, OwnedVariant,
    Variant, fdo::RequestNameFlags, message::Type, names::OwnedUniqueName,
};

const APP_ID: &str = "gg.scala.obsidian";
const OWNER: &str = "gg.scala.obsidian.GlobalShortcuts";
const DESKTOP: &str = "org.freedesktop.portal.Desktop";
const ROOT: &str = "/org/freedesktop/portal/desktop";
const SHORTCUTS: &str = "org.freedesktop.portal.GlobalShortcuts";
const SESSION: &str = "org.freedesktop.portal.Session";
const REQUEST: &str = "org.freedesktop.portal.Request";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const TIMEOUT: Duration = Duration::from_secs(5);
const CONSENT_TIMEOUT: Duration = Duration::from_secs(180);

pub type Shortcuts = Vec<(String, HashMap<String, OwnedVariant>)>;
type Results = HashMap<String, OwnedVariant>;
type BindParent = Box<dyn AsRef<str> + Send + Sync>;
type Bind = (BindParent, oneshot::Sender<Result<(), Error>>);

#[derive(Debug)]
pub enum Error {
    Busy,
    Unsupported,
    Cancelled,
    Refused,
    BindAlreadyAttempted,
    Ended,
    PortalFailure(u32),
    InvalidReply,
    TimedOut,
    Random(getrandom::Error),
    Bus(zbus::Error),
}

impl From<zbus::Error> for Error {
    fn from(error: zbus::Error) -> Self {
        Self::Bus(error)
    }
}

pub struct Action {
    pub id: String,
    pub description: String,
}

pub struct Activation {
    pub timestamp: u64,
    pub token: Option<String>,
}

#[derive(Clone)]
pub struct Control {
    commands: mpsc::Sender<Bind>,
}

pub struct Stop(oneshot::Sender<()>);

impl Stop {
    pub fn end(self) {
        let _ = self.0.send(());
    }
}

impl Control {
    pub async fn bind_after_user_request(
        &self,
        parent_window: impl AsRef<str> + Send + Sync + 'static,
    ) -> Result<(), Error> {
        let (send, receive) = oneshot::channel();
        self.commands
            .send((Box::new(parent_window), send))
            .await
            .map_err(|_| Error::Ended)?;
        receive.await.map_err(|_| Error::Ended)?
    }
}

pub fn worker(
    action: Action,
    on_activation: impl FnMut(Activation) + Send,
) -> (
    Control,
    Stop,
    watch::Receiver<Option<Shortcuts>>,
    impl Future<Output = Result<(), Error>> + Send,
) {
    let (commands, binds) = mpsc::channel(1);
    let (stop, stopped) = oneshot::channel();
    let (saved, metadata) = watch::channel(None);
    (
        Control { commands },
        Stop(stop),
        metadata,
        run(action, on_activation, binds, stopped, saved),
    )
}

async fn run(
    action: Action,
    on_activation: impl FnMut(Activation),
    binds: mpsc::Receiver<Bind>,
    mut stopped: oneshot::Receiver<()>,
    saved: watch::Sender<Option<Shortcuts>>,
) -> Result<(), Error> {
    let connection = tokio::select! {
        biased;
        _ = &mut stopped => return Ok(()),
        connection = tokio::time::timeout(TIMEOUT, Connection::session()) =>
            connection.map_err(|_| Error::TimedOut)??,
    };
    let mut portal = Portal {
        messages: MessageStream::from(&connection),
        connection: &connection,
        owner: None,
        session: None,
        pending: None,
        bind_parent: None,
    };
    let result = tokio::select! {
        biased;
        _ = &mut stopped => Ok(()),
        result = portal.serve(action, on_activation, binds, saved) => result,
    };
    portal.close_request().await;
    if let (Some(owner), Some(session)) = (&portal.owner, &portal.session) {
        close(&connection, owner, session, SESSION).await;
    }
    drop(portal);
    let _ = tokio::time::timeout(TIMEOUT, connection.close()).await;
    result
}

struct Portal<'a> {
    messages: MessageStream,
    connection: &'a Connection,
    owner: Option<OwnedUniqueName>,
    session: Option<OwnedObjectPath>,
    pending: Option<OwnedObjectPath>,
    bind_parent: Option<BindParent>,
}

impl Portal<'_> {
    async fn prepare(&mut self) -> Result<String, Error> {
        match self
            .connection
            .request_name_with_flags(OWNER, RequestNameFlags::DO_NOT_QUEUE)
            .await
        {
            Ok(_) => (),
            Err(zbus::Error::NameTaken) => return Err(Error::Busy),
            Err(error) => return Err(error.into()),
        }

        self.subscribe(
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(BUS)
                .path(BUS_PATH)
                .interface(BUS)
                .member("NameOwnerChanged")
                .arg(0, DESKTOP)
                .build()?,
        )
        .await?;
        self.owner = Some(portal_owner(self.connection).await?);
        let owner = self.owner.as_ref().unwrap().as_str();
        if !std::path::Path::new("/.flatpak-info").is_file() {
            self.connection
                .call_method(
                    Some(owner),
                    ROOT,
                    Some("org.freedesktop.host.portal.Registry"),
                    "Register",
                    &(APP_ID, Results::new()),
                )
                .await
                .map_err(portal_error)?;
        }
        let sender = self
            .connection
            .unique_name()
            .ok_or(Error::InvalidReply)?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        let token = token()?;
        let path = format!("{ROOT}/session/{sender}/{token}");
        self.subscribe(
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(owner)
                .path(path.as_str())
                .interface(SESSION)
                .member("Closed")
                .build()?,
        )
        .await?;
        self.subscribe(
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(owner)
                .path(ROOT)
                .interface(SHORTCUTS)
                .member("Activated")
                .build()?,
        )
        .await?;
        self.subscribe(
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(owner)
                .path_namespace(format!("{ROOT}/request/{sender}"))
                .interface(REQUEST)
                .member("Response")
                .build()?,
        )
        .await?;
        self.session = Some(OwnedObjectPath::try_from(path).map_err(|_| Error::InvalidReply)?);
        Ok(token)
    }

    async fn subscribe(&self, rule: MatchRule<'_>) -> Result<(), Error> {
        self.connection
            .call_method(
                Some(BUS),
                BUS_PATH,
                Some(BUS),
                "AddMatch",
                &(rule.to_string(),),
            )
            .await?;
        Ok(())
    }

    async fn serve(
        &mut self,
        action: Action,
        mut on_activation: impl FnMut(Activation),
        mut binds: mpsc::Receiver<Bind>,
        saved: watch::Sender<Option<Shortcuts>>,
    ) -> Result<(), Error> {
        let session_token = tokio::time::timeout(TIMEOUT, self.prepare())
            .await
            .map_err(|_| Error::TimedOut)??;
        let session = self.session.clone().ok_or(Error::InvalidReply)?;
        let mut created = self
            .request("CreateSession", TIMEOUT, |handle| {
                (HashMap::from([
                    ("handle_token", Variant::from(handle.to_owned())),
                    ("session_handle_token", Variant::from(session_token)),
                ]),)
            })
            .await?;
        let accepted = created
            .remove("session_handle")
            .and_then(|value| String::try_from(value).ok());
        if accepted.as_deref() != Some(session.as_str()) {
            return Err(Error::InvalidReply);
        }
        let listed = self
            .request("ListShortcuts", TIMEOUT, |handle| {
                (&session, request_options(handle))
            })
            .await
            .and_then(shortcuts)?;
        let mut active = contains_action(&listed, &action);
        saved.send_replace(Some(listed));
        let mut attempted = false;

        loop {
            tokio::select! {
                biased;
                message = self.next_message() => {
                    let message = message?;
                    if active && let Some(activation) = self.activation(&message, &action) {
                        on_activation(activation);
                    }
                }
                bind = binds.recv() => {
                    let Some((parent, mut reply)) = bind else { return Ok(()) };
                    if reply.is_closed() {
                        continue;
                    }
                    if attempted {
                        let _ = reply.send(Err(Error::BindAlreadyAttempted));
                        continue;
                    }
                    attempted = true;
                    active = false;
                    let parent_window = AsRef::<str>::as_ref(&*parent).to_owned();
                    self.bind_parent = Some(parent);
                    let result = tokio::select! {
                        biased;
                        _ = reply.closed() => Err(Error::Cancelled),
                        result = self.request("BindShortcuts", CONSENT_TIMEOUT, |handle| (
                            &session,
                            vec![(&action.id, HashMap::from([
                                ("description", Variant::from(action.description.as_str())),
                            ]))],
                            parent_window,
                            request_options(handle),
                        )) => result.and_then(shortcuts),
                    };
                    self.close_request().await;
                    if matches!(result, Err(Error::Ended)) {
                        let _ = reply.send(Err(Error::Ended));
                        return Err(Error::Ended);
                    }
                    let _ = reply.send(result.map(|bound| {
                        active = contains_action(&bound, &action);
                        saved.send_replace(Some(bound));
                    }));
                }
            }
        }
    }

    async fn request<B: Serialize + DynamicType>(
        &mut self,
        method: &str,
        deadline: Duration,
        body: impl FnOnce(&str) -> B,
    ) -> Result<Results, Error> {
        let owner = self.owner.as_ref().ok_or(Error::InvalidReply)?.clone();
        let sender = self
            .connection
            .unique_name()
            .ok_or(Error::InvalidReply)?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        let token = token()?;
        let request_prefix = format!("{ROOT}/request/{sender}/");
        let expected = OwnedObjectPath::try_from(format!("{request_prefix}{token}"))
            .map_err(|_| Error::InvalidReply)?;
        let call = Message::method_call(ROOT, method)
            .destination(owner.as_str())
            .interface(SHORTCUTS)
            .build(&body(&token))?;
        let serial = call.primary_header().serial_num();
        self.pending = Some(expected.clone());
        let result = tokio::time::timeout(deadline, async {
            self.connection.send(&call).await?;
            let mut confirmed = false;
            let mut response = None;
            while !confirmed || response.is_none() {
                let message = self.next_message().await?;
                let header = message.header();
                let sender = header.sender().map(|name| name.as_str());
                if header.reply_serial() == Some(serial) {
                    match message.message_type() {
                        Type::Error if sender == Some(owner.as_str()) || sender == Some(BUS) => {
                            return Err(portal_error(message.into()));
                        }
                        Type::MethodReturn if sender == Some(owner.as_str()) => {
                            let path: OwnedObjectPath = message.body().deserialize()?;
                            if path != expected {
                                if path.as_str().starts_with(&request_prefix) {
                                    self.pending = Some(path);
                                }
                                return Err(Error::InvalidReply);
                            }
                            confirmed = true;
                        }
                        _ => (),
                    }
                }
                if message.message_type() == Type::Signal
                    && sender == Some(owner.as_str())
                    && header
                        .path()
                        .is_some_and(|path| path.as_str() == expected.as_str())
                    && header
                        .interface()
                        .is_some_and(|name| name.as_str() == REQUEST)
                    && header
                        .member()
                        .is_some_and(|name| name.as_str() == "Response")
                {
                    response = Some(message.body().deserialize::<(u32, Results)>()?);
                }
            }
            self.pending = None;
            match response.ok_or(Error::InvalidReply)? {
                (0, results) => Ok(results),
                (1, _) => Err(Error::Cancelled),
                (code, _) => Err(Error::PortalFailure(code)),
            }
        })
        .await;
        result.map_err(|_| Error::TimedOut)?
    }

    async fn next_message(&mut self) -> Result<Message, Error> {
        let message = self
            .messages
            .next()
            .await
            .ok_or(Error::Ended)?
            .map_err(|_| Error::Ended)?;
        let header = message.header();
        if message.message_type() == Type::Signal
            && let Some(owner) = &self.owner
        {
            let sender = header.sender().map(|name| name.as_str());
            let interface = header.interface().map(|name| name.as_str());
            let member = header.member().map(|name| name.as_str());
            let path = header.path().map(|name| name.as_str());
            if sender == Some(BUS)
                && path == Some(BUS_PATH)
                && interface == Some(BUS)
                && member == Some("NameOwnerChanged")
                && let Ok((name, previous, _)) =
                    message.body().deserialize::<(String, String, String)>()
                && name == DESKTOP
                && previous == owner.as_str()
            {
                return Err(Error::Ended);
            }
            if sender == Some(owner.as_str())
                && interface == Some(SESSION)
                && member == Some("Closed")
                && path == self.session.as_ref().map(|path| path.as_str())
                && message.body().deserialize::<Results>().is_ok()
            {
                self.session = None;
                return Err(Error::Ended);
            }
        }
        Ok(message)
    }

    fn activation(&self, message: &Message, action: &Action) -> Option<Activation> {
        let header = message.header();
        if message.message_type() != Type::Signal
            || header.sender()?.as_str() != self.owner.as_ref()?.as_str()
            || header.path()?.as_str() != ROOT
            || header.interface()?.as_str() != SHORTCUTS
            || header.member()?.as_str() != "Activated"
        {
            return None;
        }
        let (session, id, timestamp, mut options) = message
            .body()
            .deserialize::<(OwnedObjectPath, String, u64, Results)>()
            .ok()?;
        if &session != self.session.as_ref()? || id != action.id {
            return None;
        }
        let token = options
            .remove("activation_token")
            .map(String::try_from)
            .transpose()
            .ok()?;
        Some(Activation { timestamp, token })
    }

    async fn close_request(&mut self) {
        if let (Some(owner), Some(path)) = (&self.owner, &self.pending) {
            close(self.connection, owner, path, REQUEST).await;
        }
        self.pending = None;
        drop(self.bind_parent.take());
    }
}

async fn close(
    connection: &Connection,
    owner: &OwnedUniqueName,
    path: &OwnedObjectPath,
    interface: &str,
) {
    let _ = tokio::time::timeout(
        TIMEOUT,
        connection.call_method(Some(owner.as_str()), path, Some(interface), "Close", &()),
    )
    .await;
}

fn token() -> Result<String, Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(Error::Random)?;
    Ok(format!("obsidian_{:032x}", u128::from_be_bytes(bytes)))
}

fn request_options(handle: &str) -> HashMap<&'static str, Variant<'static>> {
    HashMap::from([("handle_token", Variant::from(handle.to_owned()))])
}

fn contains_action(shortcuts: &Shortcuts, action: &Action) -> bool {
    shortcuts.iter().any(|(id, _)| id == &action.id)
}

fn shortcuts(mut results: Results) -> Result<Shortcuts, Error> {
    results
        .remove("shortcuts")
        .and_then(|value| Vec::try_from(value).ok())
        .ok_or(Error::InvalidReply)
}

async fn portal_owner(connection: &Connection) -> Result<OwnedUniqueName, Error> {
    let get_owner = || async {
        connection
            .call_method(Some(BUS), BUS_PATH, Some(BUS), "GetNameOwner", &(DESKTOP,))
            .await?
            .body()
            .deserialize()
    };
    match get_owner().await {
        Err(zbus::Error::MethodError(name, ..))
            if name.as_str() == "org.freedesktop.DBus.Error.NameHasNoOwner" =>
        {
            connection
                .call_method(
                    Some(BUS),
                    BUS_PATH,
                    Some(BUS),
                    "StartServiceByName",
                    &(DESKTOP, 0_u32),
                )
                .await
                .map_err(portal_error)?;
            Ok(get_owner().await?)
        }
        result => Ok(result?),
    }
}

fn portal_error(error: zbus::Error) -> Error {
    if let zbus::Error::MethodError(name, ..) = &error {
        return match name.as_str() {
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.UnknownInterface"
            | "org.freedesktop.DBus.Error.UnknownMethod" => Error::Unsupported,
            "org.freedesktop.portal.Error.NotAllowed"
            | "org.freedesktop.DBus.Error.AccessDenied" => Error::Refused,
            _ => error.into(),
        };
    }
    error.into()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
