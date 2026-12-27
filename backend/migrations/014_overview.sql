-- Bodies share the short lifetime and the administrator-only access of the other values a client sent.
ALTER TABLE raw_requests ADD COLUMN body text, ADD COLUMN content_type text,
    ADD COLUMN body_omitted boolean NOT NULL DEFAULT false;
