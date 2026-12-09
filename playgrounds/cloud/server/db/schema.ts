export const schema = `
  CREATE TABLE IF NOT EXISTS people (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    place TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    place TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS memberships (
    group_id TEXT NOT NULL REFERENCES groups(id),
    member TEXT NOT NULL,
    PRIMARY KEY (member, group_id)
  );
  CREATE TABLE IF NOT EXISTS statements (
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    value TEXT NOT NULL,
    place TEXT NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (kind, subject, value, place)
  );
  CREATE INDEX IF NOT EXISTS statements_subject ON statements (subject, place);
  CREATE INDEX IF NOT EXISTS statements_place ON statements (place);
  CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY,
    entries TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS objects (
    bucket_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (bucket_id, name)
  );
  CREATE TABLE IF NOT EXISTS secret_values (
    secret_id TEXT PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY,
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('build', 'deploy')),
    actor TEXT NOT NULL REFERENCES people(id),
    at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS operations_resource ON operations (resource_id, at);
`;
