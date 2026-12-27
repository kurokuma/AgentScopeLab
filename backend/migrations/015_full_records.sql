-- The complete exchange belongs to its session and leaves only together with it.
-- staged_at limits the values of requests that no experiment claimed.
DROP INDEX raw_requests_expiry;
ALTER TABLE raw_requests
    DROP COLUMN expires_at,
    ADD COLUMN staged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ALTER COLUMN body TYPE bytea USING convert_to(body, 'UTF8'),
    ADD COLUMN request_headers jsonb,
    ADD COLUMN response_headers jsonb,
    ADD COLUMN response_body bytea;
ALTER TABLE raw_requests RENAME COLUMN body TO request_body;
ALTER TABLE raw_requests RENAME COLUMN body_omitted TO request_body_missing;
CREATE INDEX raw_requests_unclaimed ON raw_requests (staged_at) WHERE session_id IS NULL;

-- What each WAF rule matched, next to the numbers of the rules.
ALTER TABLE waf_observations ADD COLUMN matches jsonb;
