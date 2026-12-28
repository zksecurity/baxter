-- Reserve the keyed index, never the cleartext name. Deleting a secret
-- must not let an old approval apply to its replacement.
CREATE TABLE stored_names (
    seq INTEGER PRIMARY KEY,
    ref BLOB NOT NULL UNIQUE CHECK (length(ref) = 32)
) STRICT;

-- The sealed digest covers all reservations in insertion order, including
-- names whose stored values have since been deleted.
CREATE TABLE stored_name_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    digest BLOB NOT NULL
) STRICT;
