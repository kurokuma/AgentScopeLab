CREATE TABLE imported_logs (
    id uuid PRIMARY KEY, session_id uuid NOT NULL REFERENCES sessions(id),
    source text NOT NULL CHECK (source IN ('zeek','suricata')), observed_at timestamptz,
    kind text NOT NULL, protocol text, action text, matched_request text REFERENCES http_transactions(request_id)
);
CREATE INDEX imported_logs_by_session ON imported_logs(session_id);
