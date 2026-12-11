use sha2::{Digest, Sha256};

pub const FINGERPRINT_LEN: usize = 32;

const DOMAIN: &[u8] = b"obsidian/finding-dismissal/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    Breached,
    Reused,
    Weak,
}

impl Check {
    pub const ALL: [Self; 3] = [Self::Breached, Self::Reused, Self::Weak];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Breached => "breached",
            Self::Reused => "reused",
            Self::Weak => "weak",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|check| check.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dismissal {
    pub check: Check,
    pub at: u64,
    pub password: Option<[u8; FINGERPRINT_LEN]>,
}

pub fn fingerprint(password: &str) -> [u8; FINGERPRINT_LEN] {
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(password.as_bytes());
    digest.finalize().into()
}

pub fn dismissed(entries: &[Dismissal], check: Check, password: &str) -> bool {
    entry(entries, check)
        .and_then(|entry| entry.password)
        .is_some_and(|kept| kept == fingerprint(password))
}

pub fn entry(entries: &[Dismissal], check: Check) -> Option<&Dismissal> {
    entries.iter().find(|entry| entry.check == check)
}

pub fn dismiss(entries: &[Dismissal], check: Check, password: &str, at: u64) -> Vec<Dismissal> {
    set(
        entries,
        Dismissal {
            check,
            at,
            password: Some(fingerprint(password)),
        },
    )
}

pub fn show(entries: &[Dismissal], check: Check, at: u64) -> Vec<Dismissal> {
    set(
        entries,
        Dismissal {
            check,
            at,
            password: None,
        },
    )
}

pub fn merge(local: &[Dismissal], remote: &[Dismissal]) -> Vec<Dismissal> {
    let mut merged = Vec::new();
    for check in Check::ALL {
        let winner = match (entry(local, check), entry(remote, check)) {
            (Some(local), Some(remote)) => Some(if rank(remote) > rank(local) {
                remote
            } else {
                local
            }),
            (kept, None) | (None, kept) => kept,
        };
        merged.extend(winner.copied());
    }
    merged
}

fn set(entries: &[Dismissal], entry: Dismissal) -> Vec<Dismissal> {
    let mut kept: Vec<Dismissal> = entries
        .iter()
        .copied()
        .filter(|kept| kept.check != entry.check)
        .collect();
    kept.push(entry);
    kept.sort_unstable_by_key(|entry| entry.check);
    kept
}

fn rank(entry: &Dismissal) -> (u64, bool, Option<[u8; FINGERPRINT_LEN]>) {
    (entry.at, entry.password.is_none(), entry.password)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dismissal(check: Check, at: u64, password: Option<&str>) -> Dismissal {
        Dismissal {
            check,
            at,
            password: password.map(fingerprint),
        }
    }

    #[test]
    fn a_dismissal_applies_only_to_the_password_it_was_made_for() {
        let entries = dismiss(&[], Check::Weak, "1234", 10);
        assert!(dismissed(&entries, Check::Weak, "1234"));
        assert!(!dismissed(&entries, Check::Weak, "12345"));
        assert!(!dismissed(&entries, Check::Reused, "1234"));
    }

    #[test]
    fn showing_a_finding_again_leaves_a_tombstone_that_hides_nothing() {
        let entries = show(&dismiss(&[], Check::Weak, "1234", 10), Check::Weak, 20);
        assert_eq!(entries.len(), 1);
        assert!(!dismissed(&entries, Check::Weak, "1234"));
    }

    #[test]
    fn each_check_is_dismissed_on_its_own() {
        let entries = dismiss(
            &dismiss(&[], Check::Weak, "1234", 10),
            Check::Breached,
            "1234",
            11,
        );
        assert!(dismissed(&entries, Check::Weak, "1234"));
        assert!(dismissed(&entries, Check::Breached, "1234"));
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn a_later_decision_replaces_an_earlier_one_whichever_side_it_arrives_from() {
        let early = vec![dismissal(Check::Weak, 10, Some("1234"))];
        let late = vec![dismissal(Check::Weak, 20, None)];
        assert_eq!(merge(&early, &late), late);
        assert_eq!(merge(&late, &early), late);
    }

    #[test]
    fn merging_dismissals_is_commutative_idempotent_and_keeps_both_sides_checks() {
        let local = vec![
            dismissal(Check::Breached, 5, Some("abc")),
            dismissal(Check::Weak, 30, Some("1234")),
        ];
        let remote = vec![
            dismissal(Check::Reused, 7, Some("abc")),
            dismissal(Check::Weak, 30, None),
        ];
        let merged = merge(&local, &remote);
        assert_eq!(merge(&remote, &local), merged);
        assert_eq!(merge(&merged, &merged), merged);
        assert_eq!(merge(&merged, &local), merged);
        assert_eq!(
            merged.iter().map(|entry| entry.check).collect::<Vec<_>>(),
            vec![Check::Breached, Check::Reused, Check::Weak]
        );
        assert!(dismissed(&merged, Check::Breached, "abc"));
        assert!(!dismissed(&merged, Check::Weak, "1234"));
    }

    #[test]
    fn two_decisions_made_at_the_same_moment_resolve_to_showing_the_finding() {
        let dismiss_it = vec![dismissal(Check::Weak, 30, Some("1234"))];
        let show_it = vec![dismissal(Check::Weak, 30, None)];
        assert_eq!(merge(&dismiss_it, &show_it), show_it);
        assert_eq!(merge(&show_it, &dismiss_it), show_it);
    }

    #[test]
    fn the_fingerprint_is_not_the_bare_hash_of_the_password() {
        let bare: [u8; 32] = Sha256::digest(b"1234").into();
        assert_ne!(fingerprint("1234"), bare);
        assert_eq!(fingerprint("1234"), fingerprint("1234"));
        assert_ne!(fingerprint("1234"), fingerprint("4321"));
    }

    #[test]
    fn a_check_round_trips_through_its_name() {
        for check in Check::ALL {
            assert_eq!(Check::parse(check.as_str()), Some(check));
        }
        assert_eq!(Check::parse("nothing"), None);
    }
}
