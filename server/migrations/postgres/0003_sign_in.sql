ALTER TABLE accounts ADD COLUMN email TEXT CHECK (email IS NULL OR length(email) BETWEEN 3 AND 254);
ALTER TABLE accounts ADD COLUMN sign_in_identity BYTEA CHECK (sign_in_identity IS NULL OR octet_length(sign_in_identity) <= 1024);
ALTER TABLE accounts ADD COLUMN sign_in_recovery BYTEA CHECK (sign_in_recovery IS NULL OR octet_length(sign_in_recovery) <= 4096);

CREATE UNIQUE INDEX accounts_by_email ON accounts (email);
