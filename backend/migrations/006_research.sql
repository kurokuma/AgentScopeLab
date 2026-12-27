CREATE TABLE experiment_matrices (
    id uuid PRIMARY KEY, name text NOT NULL, seed bigint NOT NULL,
    planned_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE experiment_trials (
    id uuid PRIMARY KEY, matrix_id uuid NOT NULL REFERENCES experiment_matrices(id), ordinal integer NOT NULL,
    condition text NOT NULL, replicate integer NOT NULL, group_key text NOT NULL,
    session_id uuid UNIQUE REFERENCES sessions(id), UNIQUE(matrix_id, ordinal)
);
CREATE TABLE annotations (
    id uuid PRIMARY KEY, session_id uuid NOT NULL REFERENCES sessions(id), event_id uuid REFERENCES events(event_id),
    begin_at timestamptz, end_at timestamptz, tags text[] NOT NULL DEFAULT '{}', comment text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(), actor text NOT NULL,
    CHECK (event_id IS NOT NULL OR begin_at IS NOT NULL), CHECK (end_at IS NULL OR end_at >= begin_at)
);
CREATE INDEX annotations_by_session ON annotations(session_id, created_at);
CREATE TABLE response_references (
    request_id text PRIMARY KEY REFERENCES http_transactions(request_id),
    source_id text NOT NULL CHECK (source_id ~ '^[a-f0-9]{32}$')
);
