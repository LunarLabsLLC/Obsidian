use std::future::{Future, ready};
use std::pin::Pin;

#[derive(Debug)]
pub enum Error {
    Unsupported,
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
pub struct Control;

pub struct Stop;

impl Stop {
    pub fn end(self) {}
}

impl Control {
    pub async fn bind_after_user_request(
        &self,
        _: impl AsRef<str> + Send + Sync + 'static,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
}

pub type Shortcuts = Vec<(
    String,
    std::collections::HashMap<String, zbus::OwnedVariant>,
)>;

pub fn worker(
    _: Action,
    _: impl FnMut(Activation) + Send,
) -> (
    Control,
    Stop,
    tokio::sync::watch::Receiver<Option<Shortcuts>>,
    Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>,
) {
    let (_, metadata) = tokio::sync::watch::channel(None);
    (Control, Stop, metadata, Box::pin(ready(Ok(()))))
}
