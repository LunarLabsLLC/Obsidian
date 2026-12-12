CREATE TABLE share_links (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    status_hash BLOB NOT NULL CHECK (length(status_hash) = 32),
    open_hash BLOB NOT NULL CHECK (length(open_hash) = 32),
    passcode INTEGER NOT NULL CHECK (passcode IN (0, 1)),
    size INTEGER NOT NULL CHECK (size > 0),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    view_limit INTEGER CHECK (view_limit > 0),
    views INTEGER NOT NULL DEFAULT 0 CHECK (views >= 0),
    viewed_at INTEGER,
    revoked_at INTEGER,
    sealed BLOB CHECK (length(sealed) = size),
    CHECK (views <= view_limit)
) STRICT;

CREATE INDEX share_links_by_account ON share_links (account_id);
CREATE INDEX share_links_by_expiry ON share_links (expires_at);

CREATE TABLE share_link_files (
    attachment_id BLOB NOT NULL PRIMARY KEY REFERENCES attachments (id) ON DELETE CASCADE,
    link_id BLOB NOT NULL REFERENCES share_links (id)
) STRICT;

CREATE INDEX share_link_files_by_link ON share_link_files (link_id);

CREATE TABLE share_link_views (
    link_id BLOB NOT NULL REFERENCES share_links (id) ON DELETE CASCADE,
    view_hash BLOB NOT NULL CHECK (length(view_hash) = 32),
    opened_at INTEGER NOT NULL,
    PRIMARY KEY (link_id, view_hash)
) STRICT;

CREATE INDEX share_link_views_by_time ON share_link_views (opened_at);
