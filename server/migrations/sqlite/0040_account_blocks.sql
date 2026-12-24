CREATE TABLE account_blocks (
    account_id BLOB PRIMARY KEY REFERENCES accounts (id) CHECK (length(account_id) = 16),
    reason TEXT NOT NULL CHECK (length(reason) >= 1 AND length(reason) <= 32),
    blocked_at INTEGER NOT NULL
) STRICT;
