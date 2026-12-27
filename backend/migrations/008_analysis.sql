CREATE TABLE analysis_runs (
    id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    algorithm text NOT NULL, parameters jsonb NOT NULL, result jsonb NOT NULL
);
CREATE TABLE saved_queries (
    id uuid PRIMARY KEY, owner text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    name text NOT NULL, query text NOT NULL
);
