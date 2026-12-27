ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK (kind IN ('stop','export','evaluation'));
CREATE TABLE evaluation_runs (
    id uuid PRIMARY KEY REFERENCES jobs(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    specification jsonb NOT NULL,
    split jsonb NOT NULL,
    predictions jsonb NOT NULL,
    exclusion jsonb NOT NULL,
    validation jsonb NOT NULL,
    frozen_truth jsonb NOT NULL,
    revealed_at timestamptz,
    report jsonb
);
