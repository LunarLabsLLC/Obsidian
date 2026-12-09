use obsidian_crypto::{
    Plaintext, RecoveryId, RecoveryKey, SealingKey, SigningKey, SubKey, SymmetricKey,
};

static_assertions::assert_not_impl_any!(SymmetricKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(SubKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Plaintext: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RecoveryId: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(RecoveryKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(SigningKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(SealingKey: std::fmt::Debug, std::fmt::Display, Clone);

#[test]
fn recovery_id_is_its_own_type_and_label() {
    use obsidian_crypto::{Purpose, RECOVERY_ID_LABEL};
    let root = SymmetricKey::from_bytes([5; 32]);
    assert!(root.recovery_id() == root.recovery_id());
    assert!(root.recovery_id() != SymmetricKey::from_bytes([6; 32]).recovery_id());
    assert!(
        Purpose::ALL
            .iter()
            .all(|purpose| purpose.label() != RECOVERY_ID_LABEL)
    );
}

#[test]
fn suite_ids_round_trip_and_unknown_ids_are_rejected() {
    use obsidian_crypto::Suite;
    assert_eq!(Suite::from_id(Suite::Two.id()), Some(Suite::Two));
    assert_eq!(Suite::from_id(0), None);
    assert_eq!(Suite::from_id(1), None);
    assert_eq!(Suite::from_id(3), None);
}

static_assertions::assert_impl_all!(sha2::Sha256: zeroize::ZeroizeOnDrop);
