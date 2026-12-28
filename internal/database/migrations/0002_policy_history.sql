-- Agent is a stable enrollment identifier. A fresh request session must
-- never acquire authority just because a previous session left history.
CREATE TABLE policy_agents (
    agent TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    state BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE policy_events (
    agent TEXT NOT NULL REFERENCES policy_agents(agent) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK (seq > 0),
    revision INTEGER,
    payload BLOB NOT NULL,
    PRIMARY KEY (agent, seq)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX policy_revision ON policy_events(agent, revision)
    WHERE revision IS NOT NULL;

-- A conversation can be much larger than the timeline index. Leave it
-- untouched on unrelated policy or approval writes.
CREATE TABLE policy_cursors (
    agent TEXT PRIMARY KEY REFERENCES policy_agents(agent) ON DELETE CASCADE,
    payload BLOB NOT NULL
) STRICT, WITHOUT ROWID;
