-- Keys behind the per-session references. They are destroyed when the session closes.
CREATE TABLE clue_keys (
    session_id uuid PRIMARY KEY REFERENCES sessions(id),
    key bytea NOT NULL
);

-- Values a client sent, readable by administrators only and deleted at expires_at.
CREATE TABLE raw_requests (
    request_id text PRIMARY KEY,
    session_id uuid REFERENCES sessions(id),
    uri text NOT NULL,
    user_agent text,
    expires_at timestamptz NOT NULL
);
CREATE INDEX raw_requests_expiry ON raw_requests (expires_at);

CREATE TABLE raw_cursor (
    file text PRIMARY KEY,
    byte_offset bigint NOT NULL
);
