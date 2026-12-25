CREATE TABLE email_aliases (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts (id) CHECK (octet_length(account_id) = 16),
    address TEXT NOT NULL UNIQUE CHECK (length(address) BETWEEN 3 AND 254),
    created_at BIGINT NOT NULL
);

CREATE INDEX email_aliases_by_account ON email_aliases (account_id, created_at, id);

CREATE TABLE email_alias_tombstones (
    address TEXT PRIMARY KEY CHECK (length(address) BETWEEN 3 AND 254),
    released_at BIGINT NOT NULL
);

CREATE TABLE email_alias_over_limit (
    account_id BYTEA PRIMARY KEY REFERENCES accounts (id) CHECK (octet_length(account_id) = 16),
    since BIGINT NOT NULL
);

CREATE FUNCTION email_aliases_not_tombstoned() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM email_alias_tombstones WHERE address = NEW.address) THEN
        RAISE EXCEPTION 'alias address is released';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER email_aliases_not_tombstoned BEFORE INSERT ON email_aliases
    FOR EACH ROW EXECUTE FUNCTION email_aliases_not_tombstoned();
