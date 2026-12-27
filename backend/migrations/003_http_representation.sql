ALTER TABLE http_transactions
    ADD COLUMN details jsonb NOT NULL DEFAULT '{"availability":"missing"}' CHECK (jsonb_typeof(details) = 'object');
