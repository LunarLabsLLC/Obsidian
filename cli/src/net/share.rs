use obsidian_generator::{PassphraseOptions, passphrase};
use obsidian_sync::link::LinkCreateRequest;
use obsidian_vault::{AttachmentId, ShareContent, ShareLink};
use zeroize::Zeroizing;

use crate::error::CliError;

pub struct PreparedLink {
    pub link: ShareLink,
    pub passcode: Option<Zeroizing<String>>,
    pub request: LinkCreateRequest,
}

pub fn prepare(
    content: &ShareContent,
    lifetime_secs: u64,
    view_limit: Option<u64>,
    with_passcode: bool,
    files: Vec<AttachmentId>,
) -> Result<PreparedLink, CliError> {
    let link = ShareLink::generate()?;
    let passcode = with_passcode
        .then(|| {
            passphrase(&PassphraseOptions {
                words: 4,
                ..PassphraseOptions::default()
            })
        })
        .transpose()?;
    let sealed = link.seal(passcode.as_deref().map(String::as_str), content)?;
    let request = LinkCreateRequest::new(sealed, lifetime_secs, view_limit, files)?;
    Ok(PreparedLink {
        link,
        passcode,
        request,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_links_round_trip_through_existing_wire_and_recipient_primitives() {
        let content = ShareContent::text(Some("Test note"), "Synthetic share text").unwrap();
        let prepared = prepare(&content, 3600, Some(5), true, Vec::new()).unwrap();
        let request = LinkCreateRequest::from_cbor(&prepared.request.to_cbor().unwrap()).unwrap();
        let url = prepared.link.url("https://example.test");
        let (_, link) = ShareLink::parse(&url).unwrap();
        let passcode = prepared.passcode.as_deref().unwrap();
        assert_eq!(link.id(), request.id);
        assert!(request.passcode);
        assert_eq!(request.lifetime_secs, 3600);
        assert_eq!(request.view_limit, Some(5));
        assert!(link.unlock(None).unwrap().open(&request.sealed).is_err());
        let opened = link
            .unlock(Some(passcode))
            .unwrap()
            .open(&request.sealed)
            .unwrap();
        let ShareContent::Text { title, text } = opened else {
            panic!("expected a text share");
        };
        assert_eq!(title.as_deref(), Some("Test note"));
        assert_eq!(text.as_str(), "Synthetic share text");
    }
}
