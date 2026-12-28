use obsidian_sync::{MAX_REGISTRY_BATCH_ENTRIES, RegistryResponse, SyncError, whole_registry};
use obsidian_vault::MAX_REGISTRY_ENTRIES;

type Whole = Result<Vec<Vec<u8>>, SyncError>;

const PAGE: usize = MAX_REGISTRY_BATCH_ENTRIES;

fn entry(seq: usize) -> Vec<u8> {
    seq.to_be_bytes().to_vec()
}

fn page(entries: Vec<Vec<u8>>) -> Result<Vec<u8>, SyncError> {
    RegistryResponse {
        entries,
        receipt: None,
    }
    .to_cbor()
}

fn read(held: usize) -> (Whole, Vec<Option<u64>>) {
    let mut asked = Vec::new();
    let entries = whole_registry(|after| {
        asked.push(after);
        let first = after.map_or(0, |seq| usize::try_from(seq).unwrap() + 1);
        page((first..held).take(PAGE).map(entry).collect())
    });
    (entries, asked)
}

#[test]
fn every_page_of_a_registry_is_read_in_order() {
    for (held, asked) in [
        (1, vec![None]),
        (PAGE - 1, vec![None]),
        (PAGE, vec![None, Some(255)]),
        (PAGE + 1, vec![None, Some(255)]),
        (2 * PAGE, vec![None, Some(255), Some(511)]),
        (2 * PAGE + 1, vec![None, Some(255), Some(511)]),
    ] {
        let (entries, pages) = read(held);
        assert_eq!(entries.unwrap(), (0..held).map(entry).collect::<Vec<_>>());
        assert_eq!(pages, asked);
    }
}

#[test]
fn reading_stops_at_the_most_entries_an_account_may_have() {
    let (entries, _) = read(MAX_REGISTRY_ENTRIES);
    assert_eq!(entries.unwrap().len(), MAX_REGISTRY_ENTRIES);

    let (refused, pages) = read(usize::MAX);
    assert_eq!(refused, Err(SyncError::TooLarge));
    assert_eq!(pages.len(), MAX_REGISTRY_ENTRIES / PAGE + 1);
}

#[test]
fn reading_stops_at_the_most_bytes_an_account_may_have() {
    let mut pages = 0;
    let refused = whole_registry(|_| {
        pages += 1;
        page(vec![vec![0; 8_000]; PAGE])
    });
    assert_eq!(refused, Err(SyncError::TooLarge));
    assert_eq!(pages, 3);
}

#[test]
fn a_page_that_cannot_be_read_ends_the_reading() {
    let mut pages = 0;
    let refused = whole_registry(|after| {
        pages += 1;
        match after {
            None => page((0..PAGE).map(entry).collect()),
            Some(_) => Err(SyncError::StaleResponse),
        }
    });
    assert_eq!(refused, Err(SyncError::StaleResponse));
    assert_eq!(pages, 2);
}
