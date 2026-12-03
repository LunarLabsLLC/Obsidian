use wayland_client::protocol::wl_registry;
use wayland_client::{Connection, Dispatch, QueueHandle};
use wayland_protocols_plasma::fake_input::client::org_kde_kwin_fake_input::OrgKdeKwinFakeInput;

const KEY_ENTER: u32 = 28;

struct State(Option<OrgKdeKwinFakeInput>);

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
            && interface == "org_kde_kwin_fake_input"
        {
            state.0 = Some(registry.bind(name, version.min(4), qh, ()));
        }
    }
}

impl Dispatch<OrgKdeKwinFakeInput, ()> for State {
    fn event(
        _: &mut Self,
        _: &OrgKdeKwinFakeInput,
        _: <OrgKdeKwinFakeInput as wayland_client::Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

fn evdev(c: char) -> Option<u32> {
    let row = |s: &str, first: u32| s.find(c).map(|i| first + i as u32);
    row("1234567890-", 2)
        .or_else(|| row("qwertyuiop", 16))
        .or_else(|| row("asdfghjkl", 30))
        .or_else(|| row("zxcvbnm", 44))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = std::env::args()
        .nth(1)
        .ok_or("usage: wl_fake_type <text>")?;
    let conn = Connection::connect_to_env()?;
    let mut queue = conn.new_event_queue();
    let qh = queue.handle();
    conn.display().get_registry(&qh, ());
    let mut state = State(None);
    queue.roundtrip(&mut state)?;
    let fake = state
        .0
        .take()
        .ok_or("org_kde_kwin_fake_input not advertised to this client")?;
    fake.authenticate("obsidian-s5 spike".into(), "type into the spike".into());
    let codes = text
        .chars()
        .map(|c| evdev(c).ok_or("unsupported character"))
        .collect::<Result<Vec<_>, _>>()?;
    let enter = std::env::args().nth(2).as_deref() != Some("noenter");
    for code in codes.into_iter().chain(enter.then_some(KEY_ENTER)) {
        fake.keyboard_key(code, 1);
        fake.keyboard_key(code, 0);
        queue.roundtrip(&mut state)?;
    }
    println!(
        "fake_input typed {} keys enter={enter}",
        text.chars().count()
    );
    Ok(())
}
