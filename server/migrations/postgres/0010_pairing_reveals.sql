ALTER TABLE sync_mailboxes
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'pairing' CHECK (kind IN ('pairing', 'pairing-challenge')),
    ADD COLUMN reveal_posted BIGINT NOT NULL DEFAULT 0 CHECK (reveal_posted IN (0, 1)),
    ADD COLUMN reveal_nonce BYTEA CHECK (reveal_nonce IS NULL OR octet_length(reveal_nonce) = 32);

ALTER TABLE sync_mailboxes
    ADD CONSTRAINT sync_mailboxes_reveal_kind CHECK (kind = 'pairing-challenge' OR reveal_posted = 0),
    ADD CONSTRAINT sync_mailboxes_reveal_posted CHECK (reveal_nonce IS NULL OR reveal_posted = 1),
    ADD CONSTRAINT sync_mailboxes_challenge_blob
        CHECK (kind <> 'pairing-challenge' OR blob IS NULL OR octet_length(blob) <= 256);
