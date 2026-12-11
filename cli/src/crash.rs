use std::borrow::Cow;
use std::path::Path;

use panic::{Color, Messages, Metadata, PanicStyle, print_msg};

const REPOSITORY: &str = "https://github.com/ScalaStudios/Obsidian";

pub fn install() {
    if PanicStyle::default() == PanicStyle::Human {
        hook();
    }
}

fn hook() {
    let metadata = metadata();
    std::panic::set_hook(Box::new(move |_| {
        let _ = print_msg::<&Path>(None, &metadata);
    }));
}

fn metadata() -> Metadata {
    Metadata {
        messages: Messages {
            head: (
                Some(Cow::Borrowed(
                    "obsidian %(version) stopped on an internal error.",
                )),
                Color::Red,
            ),
            body: (
                Some(Cow::Borrowed(
                    "No report was written and nothing was sent anywhere.",
                )),
                Color::White,
            ),
            footer: (
                Some(Cow::Borrowed(
                    "Run the command again with RUST_BACKTRACE=1 for the panic output, then report it at %(repository)/issues. Read that output before posting it.",
                )),
                Color::Green,
            ),
        },
        name: Cow::Borrowed("obsidian"),
        short_name: Cow::Borrowed("obsidian"),
        version: Cow::Borrowed(env!("CARGO_PKG_VERSION")),
        repository: Cow::Borrowed(REPOSITORY),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::{REPOSITORY, hook, metadata};
    use panic::PanicStyle;

    const CHILD: &str = "OBSIDIAN_CRASH_HOOK_CHILD";
    const PAYLOAD: &str = "canary-panic-payload-7b31";

    #[test]
    fn the_messages_never_offer_a_report_file() {
        let metadata = metadata();
        assert_eq!(metadata.repository, REPOSITORY);
        let head = metadata.messages.head.0.unwrap();
        let body = metadata.messages.body.0.unwrap();
        let footer = metadata.messages.footer.0.unwrap();
        for message in [&head, &body, &footer] {
            assert!(!message.contains("%(file_path)"), "{message}");
        }
        assert!(footer.contains("%(repository)"), "{footer}");
    }

    #[test]
    fn a_debug_build_keeps_the_rust_panic_output() {
        assert!(PanicStyle::default() == PanicStyle::Debug);
    }

    #[test]
    fn the_hook_prints_without_the_payload_or_a_report() {
        if std::env::var_os(CHILD).is_some() {
            hook();
            let _ = std::thread::spawn(|| panic!("{PAYLOAD}")).join();
            return;
        }
        let temporary =
            std::env::temp_dir().join(format!("obsidian-crash-hook-{}", std::process::id()));
        std::fs::create_dir_all(&temporary).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "crash::tests::the_hook_prints_without_the_payload_or_a_report",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", &temporary)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let left = std::fs::read_dir(&temporary).unwrap().count();
        std::fs::remove_dir_all(&temporary).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("stopped on an internal error"), "{stderr}");
        assert!(stderr.contains(REPOSITORY), "{stderr}");
        assert!(!stderr.contains(PAYLOAD), "{stderr}");
        assert_eq!(left, 0);
    }
}
