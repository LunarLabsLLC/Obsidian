ALTER TABLE sync_mailboxes ADD COLUMN kind TEXT NOT NULL DEFAULT 'pairing';

ALTER TABLE sync_mailboxes ADD COLUMN reveal_posted INTEGER NOT NULL DEFAULT 0;

ALTER TABLE sync_mailboxes ADD COLUMN reveal_nonce BLOB;
