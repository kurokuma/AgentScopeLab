CREATE TABLE presentation (
    singleton boolean PRIMARY KEY CHECK(singleton),
    revision integer NOT NULL DEFAULT 1,
    session_id uuid REFERENCES sessions(id),
    cursor bigint NOT NULL DEFAULT 0,
    paused boolean NOT NULL DEFAULT true,
    language text NOT NULL DEFAULT 'ja',
    theme text NOT NULL DEFAULT 'dark',
    text_scale integer NOT NULL DEFAULT 100,
    stop_kind text
);
INSERT INTO presentation(singleton) VALUES(true);
