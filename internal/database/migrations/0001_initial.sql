-- The namespace keeps its canonical representation so operators can still
-- compare offline checkpoints made by earlier versions of Baxter.
CREATE TABLE namespace (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot BLOB NOT NULL,
    authenticator BLOB NOT NULL
) STRICT;

-- Only the encrypted payload contains approval or secret metadata. A
-- reference's index must not expose the reference itself.
CREATE TABLE approvals (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload BLOB NOT NULL
) STRICT;

CREATE TABLE secrets (
    ref BLOB PRIMARY KEY,
    payload BLOB NOT NULL
) STRICT, WITHOUT ROWID;

-- Deleting the last secret must not allow reuse of its reference.
CREATE TABLE secret_counters (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload BLOB NOT NULL
) STRICT;
