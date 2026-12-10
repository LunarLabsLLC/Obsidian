ALTER TABLE sync_mailboxes ADD COLUMN kind TEXT NOT NULL DEFAULT 'pairing'
    CHECK (kind IN ('pairing', 'pairing-challenge'));

ALTER TABLE sync_mailboxes ADD COLUMN reveal_posted INTEGER NOT NULL DEFAULT 0
    CHECK (reveal_posted IN (0, 1));

ALTER TABLE sync_mailboxes ADD COLUMN reveal_nonce BLOB
    CHECK (reveal_nonce IS NULL OR length(reveal_nonce) = 32);
