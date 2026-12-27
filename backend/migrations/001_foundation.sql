CREATE TABLE login_sessions (
    token_hash text PRIMARY KEY,
    username text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin', 'viewer')),
    csrf_token text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE TABLE audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text,
    action text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed')),
    data jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE sessions (
    id uuid PRIMARY KEY,
    parent_id uuid REFERENCES sessions (id),
    state text NOT NULL CHECK (state IN ('DRAFT', 'PREPARING', 'RUNNING', 'DRAINING', 'SEALED', 'INCOMPLETE')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    ended_at timestamptz,
    environment_hash text,
    versions jsonb NOT NULL DEFAULT '{}',
    seed bigint NOT NULL,
    configuration jsonb NOT NULL DEFAULT '{}',
    quality jsonb NOT NULL DEFAULT '{}',
    next_seq bigint NOT NULL DEFAULT 1
);

CREATE SCHEMA ground_truth;
CREATE TABLE ground_truth.labels (
    session_id uuid PRIMARY KEY REFERENCES sessions (id) ON DELETE CASCADE,
    category text,
    tool text,
    tool_version text,
    model text,
    instructions text,
    operator_name text,
    label_basis text
);

CREATE TABLE events (
    event_id uuid PRIMARY KEY,
    schema_version smallint NOT NULL CHECK (schema_version = 1),
    session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE RESTRICT,
    seq bigint NOT NULL CHECK (seq > 0),
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    source text NOT NULL,
    kind text NOT NULL,
    request_id text,
    connection_id text,
    trace_id text,
    config_rev integer NOT NULL CHECK (config_rev > 0),
    evidence text NOT NULL CHECK (evidence IN ('observed', 'confirmed', 'inferred', 'unknown')),
    evidence_event_ids uuid[] NOT NULL DEFAULT '{}',
    data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
    UNIQUE (session_id, seq),
    CHECK (evidence <> 'inferred' OR cardinality(evidence_event_ids) > 0)
);

CREATE INDEX events_by_time ON events (session_id, observed_at, seq);
CREATE INDEX events_by_request ON events (request_id) WHERE request_id IS NOT NULL;

CREATE FUNCTION reject_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'events are append-only';
END;
$$;

CREATE TRIGGER events_append_only
    BEFORE UPDATE OR DELETE ON events FOR EACH ROW EXECUTE FUNCTION reject_event_mutation();

CREATE TABLE event_outbox (
    event_id uuid PRIMARY KEY REFERENCES events (event_id),
    sent_at timestamptz,
    attempts integer NOT NULL DEFAULT 0
);
