ALTER TABLE sync_mailboxes ADD COLUMN kind TEXT NOT NULL DEFAULT 'pairing'
    CHECK (kind IN ('pairing', 'pairing-challenge'));

ALTER TABLE sync_mailboxes ADD COLUMN reveal_posted BIGINT NOT NULL DEFAULT 0
    CHECK (reveal_posted IN (0, 1));

ALTER TABLE sync_mailboxes ADD COLUMN reveal_nonce BYTEA
    CHECK (reveal_nonce IS NULL OR length(reveal_nonce) = 32);
