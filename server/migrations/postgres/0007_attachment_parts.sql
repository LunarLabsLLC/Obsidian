ALTER TABLE attachments ADD COLUMN size BIGINT NOT NULL DEFAULT 0 CHECK (size >= 0);

CREATE TABLE attachment_parts (
    attachment_id BYTEA NOT NULL REFERENCES attachments (id),
    part BIGINT NOT NULL CHECK (part >= 0),
    PRIMARY KEY (attachment_id, part)
);
