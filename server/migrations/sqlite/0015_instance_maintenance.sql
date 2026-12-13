CREATE TABLE instance_maintenance (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    banner TEXT NOT NULL DEFAULT ''
);

INSERT INTO instance_maintenance (id) VALUES (1);
