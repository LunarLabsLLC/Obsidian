CREATE TABLE share_links (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    status_hash BYTEA NOT NULL CHECK (octet_length(status_hash) = 32),
    open_hash BYTEA NOT NULL CHECK (octet_length(open_hash) = 32),
    passcode BIGINT NOT NULL CHECK (passcode IN (0, 1)),
    size BIGINT NOT NULL CHECK (size > 0),
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    view_limit BIGINT CHECK (view_limit > 0),
    views BIGINT NOT NULL DEFAULT 0 CHECK (views >= 0),
    viewed_at BIGINT,
    revoked_at BIGINT,
    sealed BYTEA CHECK (octet_length(sealed) = size),
    CHECK (views <= view_limit)
);

CREATE INDEX share_links_by_account ON share_links (account_id);
CREATE INDEX share_links_by_expiry ON share_links (expires_at);

CREATE TABLE share_link_files (
    attachment_id BYTEA NOT NULL PRIMARY KEY REFERENCES attachments (id) ON DELETE CASCADE,
    link_id BYTEA NOT NULL REFERENCES share_links (id)
);

CREATE INDEX share_link_files_by_link ON share_link_files (link_id);

CREATE TABLE share_link_views (
    link_id BYTEA NOT NULL REFERENCES share_links (id) ON DELETE CASCADE,
    view_hash BYTEA NOT NULL CHECK (octet_length(view_hash) = 32),
    opened_at BIGINT NOT NULL,
    PRIMARY KEY (link_id, view_hash)
);

CREATE INDEX share_link_views_by_time ON share_link_views (opened_at);
