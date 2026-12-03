CREATE TABLE attachments (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    owner_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    created_at BIGINT NOT NULL
);

CREATE INDEX attachments_by_owner ON attachments (owner_id);

CREATE FUNCTION attachments_write_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'attachments are write-once';
END;
$$;

CREATE TRIGGER attachments_write_once BEFORE UPDATE ON attachments
    FOR EACH ROW EXECUTE FUNCTION attachments_write_once();
