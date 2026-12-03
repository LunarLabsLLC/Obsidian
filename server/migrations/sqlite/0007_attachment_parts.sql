ALTER TABLE attachments ADD COLUMN size INTEGER NOT NULL DEFAULT 0 CHECK (size >= 0);

CREATE TABLE attachment_parts (
    attachment_id BLOB NOT NULL REFERENCES attachments (id),
    part INTEGER NOT NULL CHECK (part >= 0),
    PRIMARY KEY (attachment_id, part)
) STRICT;
