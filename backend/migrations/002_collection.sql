CREATE TABLE lab_runtime (
    singleton boolean PRIMARY KEY CHECK (singleton),
    active_session uuid REFERENCES sessions(id),
    generation integer NOT NULL DEFAULT 1
);

INSERT INTO lab_runtime (singleton) VALUES (true);

CREATE TABLE admission_receipts (
    request_id text PRIMARY KEY CHECK (request_id ~ '^[0-9a-f]{32}$'),
    session_id uuid NOT NULL REFERENCES sessions(id),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX admissions_by_session ON admission_receipts (session_id);

CREATE FUNCTION lab_admit(new_id text) RETURNS TABLE (run_id uuid, active_generation integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF new_id !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'Invalid request identifier';
    END IF;
    SELECT active_session, generation INTO run_id, active_generation FROM public.lab_runtime FOR SHARE;
    IF run_id IS NOT NULL THEN
        INSERT INTO public.admission_receipts (request_id, session_id) VALUES (new_id, run_id)
        ON CONFLICT (request_id) DO NOTHING;
    END IF;
    RETURN NEXT;
END;
$$;

REVOKE ALL ON FUNCTION lab_admit(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_admit(text) TO lab_ingress;

CREATE TABLE ingress_cursor (
    singleton boolean PRIMARY KEY CHECK (singleton),
    byte_offset bigint NOT NULL DEFAULT 0,
    bad_records bigint NOT NULL DEFAULT 0,
    outside_count bigint NOT NULL DEFAULT 0,
    last_poll_at timestamptz
);

INSERT INTO ingress_cursor (singleton) VALUES (true);

CREATE TABLE http_transactions (
    request_id text PRIMARY KEY REFERENCES admission_receipts(request_id),
    event_id uuid NOT NULL UNIQUE REFERENCES events(event_id),
    session_id uuid NOT NULL REFERENCES sessions(id),
    received_at timestamptz NOT NULL,
    completed_at timestamptz NOT NULL,
    method text NOT NULL,
    route text NOT NULL,
    protocol text NOT NULL,
    status smallint,
    upstream_status smallint,
    timed_ms integer NOT NULL,
    request_wire_bytes bigint NOT NULL,
    response_body_bytes bigint NOT NULL
);

CREATE INDEX http_transactions_by_session ON http_transactions (session_id, received_at);

CREATE TABLE idempotent_operations (
    actor text NOT NULL,
    operation text NOT NULL,
    request_key text NOT NULL,
    body_digest text NOT NULL,
    status integer NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (actor, operation, request_key)
);

CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('stop', 'export')),
    session_id uuid NOT NULL REFERENCES sessions(id),
    input jsonb NOT NULL DEFAULT '{}',
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'succeeded', 'failed')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    expires_at timestamptz,
    error text,
    media_type text,
    artifact bytea
);

CREATE INDEX queued_jobs ON jobs (created_at) WHERE state = 'queued';
