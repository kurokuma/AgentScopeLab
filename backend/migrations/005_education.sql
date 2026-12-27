CREATE TABLE policy_revisions (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id uuid REFERENCES sessions(id),
    actor text,
    reason text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    effective_at timestamptz,
    outcome text NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'applied', 'failed')),
    failure text,
    configuration jsonb NOT NULL
);

CREATE TABLE environment_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    active_rev integer NOT NULL REFERENCES policy_revisions(id)
);

ALTER TABLE sessions ADD COLUMN admission_closed_at timestamptz;
ALTER TABLE admission_receipts ADD COLUMN admission_source text NOT NULL DEFAULT 'proxy'
    CHECK (admission_source IN ('proxy', 'waf'));

CREATE TABLE waf_cursor (
    singleton boolean PRIMARY KEY CHECK (singleton),
    byte_offset bigint NOT NULL DEFAULT 0
);
INSERT INTO waf_cursor (singleton) VALUES (true);

CREATE TABLE waf_observations (
    request_id text PRIMARY KEY,
    rule_ids integer[] NOT NULL,
    response_status integer,
    score integer,
    event_id uuid REFERENCES events(event_id),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE pending_waf_http (
    request_id text PRIMARY KEY,
    data jsonb NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE normal_observations (
    request_id text PRIMARY KEY REFERENCES http_transactions(request_id),
    session_id uuid NOT NULL REFERENCES sessions(id),
    scenario text NOT NULL,
    success boolean NOT NULL,
    blocked boolean NOT NULL
);
CREATE INDEX normal_by_session ON normal_observations (session_id);
