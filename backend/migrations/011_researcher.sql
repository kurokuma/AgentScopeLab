ALTER TABLE login_sessions DROP CONSTRAINT login_sessions_role_check;
ALTER TABLE login_sessions ADD CONSTRAINT login_sessions_role_check CHECK (role IN ('admin','researcher','viewer'));
