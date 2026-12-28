-- One encrypted snapshot of the last use of configured credentials.
-- No event history, request data, or credential values are kept here.
CREATE TABLE credential_usage (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload BLOB NOT NULL
) STRICT;
