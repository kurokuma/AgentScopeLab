CREATE TABLE ingress_endpoints (
    request_id text PRIMARY KEY REFERENCES http_transactions(request_id),
    client inet NOT NULL,
    server inet NOT NULL,
    client_port integer NOT NULL CHECK (client_port BETWEEN 1 AND 65535),
    server_port integer NOT NULL CHECK (server_port IN (8080, 8443))
);

CREATE TABLE frame_links (
    request_id text PRIMARY KEY REFERENCES http_transactions(request_id),
    confidence text NOT NULL CHECK (confidence IN ('exact', 'candidate', 'connection_only', 'unmatched')),
    reason text NOT NULL,
    stream integer,
    frame_refs jsonb NOT NULL CHECK (jsonb_typeof(frame_refs) = 'array'),
    algorithm_version smallint NOT NULL DEFAULT 1
);
