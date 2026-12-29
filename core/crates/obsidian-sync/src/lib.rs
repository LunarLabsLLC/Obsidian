mod account_keys;
pub mod api;
pub mod attachment;
pub mod auth;
pub mod cbor;
mod client;
pub mod deletion;
pub mod emergency;
mod error;
pub mod hosted;
pub mod link;
mod linked;
pub mod membership;
pub mod org;
pub mod org_owner;
pub mod org_recovery;
pub mod pairing;
mod pairing_flow;
mod pairing_session;
pub mod proof;
pub mod recovery;
mod registry;
pub mod service_account;
pub mod session;
mod sign_in;
pub mod url;

pub use account_keys::{AccountLogin, HostedTicket, KeyChange};
pub use api::{
    AccountCreateRequest, AccountCreateResponse, AccountIdentity, BreachSource, CommitWriteRequest,
    CommitWriteResponse, CommitsReadResponse, DEFAULT_STORAGE_QUOTA_BYTES, EpochBlobResponse,
    EpochVault, EpochWriteRequest, EpochWriteResponse, HeadRef, HeadsResponse, MAX_COMMIT_BATCH,
    MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT, MAX_ENVELOPE_WIRE_LEN, MAX_EPOCH_BLOB_LEN,
    MAX_EPOCH_REQUEST_LEN, MAX_INVITE_LEN, MAX_MAILBOX_BLOB_LEN, MAX_PAGE_TOKEN_LEN,
    MAX_PAIRING_CHALLENGE_LEN, MAX_PAIRING_REVEAL_LEN, MAX_RECORDS_PER_VAULT,
    MAX_REGISTRY_BATCH_ENTRIES, MAX_VAULTS_PER_ACCOUNT, MAX_VERSIONS_LEN, MAX_WRAPPED_KEY_WIRE_LEN,
    MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse,
    MaintenanceStatus, PairingRevealRequest, RegistryAppendRequest, RegistryAppendResponse,
    RegistryResponse, ServerInfo, ServerLimits, SignupMode, SnapshotPageResponse, SyncErrorBody,
    SyncErrorCode, SyncedDevicesResponse, UploadChunkRequest, UploadCreateResponse, VaultHead,
    VaultPin, WIRE_VERSION, WireRecord, WireRecordState,
};
pub use client::{
    Client, ClientRequest, Pull, PushOutcome, RequestStamp, VaultPush, buffer_history,
    ensure_history_span, ensure_snapshot_capacity,
};
pub use error::SyncError;
pub use linked::{EpochRotation, IdentityRotation, VaultCreate, VaultRemoval};
pub use obsidian_vault::{
    CounterDrift, Hash, JTI_LEN, MAX_RECEIPT_LEN, RECEIPT_LABEL, Receipt, ReceiptVault,
    ServerReceipt, counter_drift,
};
pub use pairing::{
    MAX_PAIRING_PAYLOAD_LEN, MAX_PAIRING_QR_LEN, MAX_PAIRING_RECEIPTS, PAIRING_BLOB_INFO,
    PAIRING_CHALLENGE_ID_LABEL, PAIRING_COMMIT_LABEL, PAIRING_ID_LEN, PAIRING_OFFLINE_SERVER,
    PAIRING_TRANSCRIPT_LABEL, PAIRING_VERSION, PairingPayload, PairingQr, READ_SECRET_LEN,
    SealedPairingPayload, VerificationCode, pairing_aad, pairing_commitment,
    pairing_transcript_hash, pairing_verification_code,
};
pub use pairing_flow::{MAX_CODE_ATTEMPTS, PairedDevice, PairingApproval, PairingJoin};
pub use pairing_session::{
    PAIRING_TTL_MS, PairingAppend, PairingBootstrap, PairingMailbox, PairingOffer, PairingRead,
    PairingScan, PendingPairing, VerifiedPairing,
};
pub use proof::{
    BODY_GRACE_SECS, HANDLING_GRACE_SECS, HttpMethod, MAX_PROOF_HEADER_LEN, MIN_BODY_BYTES_PER_SEC,
    OPERATOR_PROOF_LABEL, PROOF_CLOCK_WINDOW_SECS, PROOF_VERSION, RECOVERY_PROOF_LABEL,
    REQUEST_PROOF_LABEL, RecoveryProof, RequestProof, check_proof_window, latest_landing_secs,
};
pub use registry::whole_registry;
pub use sign_in::{SignIn, SignInAppend, SignInSetup};
pub use url::{
    MAX_URL_LEN, breach_source_matches_server, is_loopback_or_unspecified, is_loopback_url,
    loopback_breach_source_allowed, validate_htu, validate_server_url,
};
