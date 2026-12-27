-- The ingress writes one access log per hour, so each file needs its own offset.
CREATE TABLE access_cursor (
    file text PRIMARY KEY,
    byte_offset bigint NOT NULL
);
INSERT INTO access_cursor SELECT 'access.jsonl', byte_offset FROM ingress_cursor WHERE byte_offset > 0;
ALTER TABLE ingress_cursor DROP COLUMN byte_offset;

-- The first record identifies the file, so a truncated and refilled log is read from its start.
ALTER TABLE waf_cursor ADD COLUMN head text, ADD COLUMN since timestamptz;

ALTER TABLE jobs DROP CONSTRAINT jobs_state_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_state_check CHECK (state IN ('queued','running','succeeded','failed'));
ALTER TABLE jobs ADD COLUMN attempts integer NOT NULL DEFAULT 0;

-- Runs derived from one origin stay in one evaluation group even after the origin is deleted.
ALTER TABLE sessions ADD COLUMN root_id uuid;
WITH RECURSIVE origin AS (
    SELECT id, id AS root FROM sessions WHERE parent_id IS NULL
    UNION ALL SELECT s.id, o.root FROM sessions s JOIN origin o ON s.parent_id = o.id
)
UPDATE sessions s SET root_id = o.root FROM origin o WHERE o.id = s.id;
UPDATE sessions SET root_id = id WHERE root_id IS NULL;
ALTER TABLE sessions ALTER COLUMN root_id SET NOT NULL;

CREATE FUNCTION fill_session_root() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.root_id IS NULL THEN
        SELECT root_id INTO NEW.root_id FROM sessions WHERE id = NEW.parent_id;
        NEW.root_id := COALESCE(NEW.root_id, NEW.id);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER session_root BEFORE INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION fill_session_root();

-- Events stay append-only. Only the deletion of a whole session may remove them.
CREATE OR REPLACE FUNCTION reject_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('lab.deleting_session', true) = OLD.session_id::text THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'events are append-only';
END;
$$;

CREATE INDEX annotations_by_event ON annotations (event_id);
CREATE INDEX waf_observations_by_event ON waf_observations (event_id);
CREATE INDEX imported_logs_by_request ON imported_logs (matched_request);
CREATE INDEX raw_requests_by_session ON raw_requests (session_id);
CREATE INDEX sessions_by_parent ON sessions (parent_id);

ALTER TABLE evaluation_runs ADD COLUMN control jsonb;
