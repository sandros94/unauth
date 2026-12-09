CREATE TABLE orgs (
  id text PRIMARY KEY,
  name text NOT NULL,
  place text COLLATE "C" NOT NULL UNIQUE
);

CREATE TABLE people (
  id text PRIMARY KEY,
  name text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  org_id text REFERENCES orgs (id)
);

CREATE TABLE teams (
  id text PRIMARY KEY,
  name text NOT NULL,
  org_id text NOT NULL REFERENCES orgs (id)
);

CREATE TABLE memberships (
  team_id text NOT NULL REFERENCES teams (id),
  member text NOT NULL REFERENCES people (id),
  PRIMARY KEY (member, team_id)
);

CREATE TABLE items (
  id text PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('drive', 'folder', 'file')),
  name text NOT NULL,
  org_id text NOT NULL REFERENCES orgs (id),
  parent_id text REFERENCES items (id),
  place text COLLATE "C" NOT NULL UNIQUE,
  content text NOT NULL DEFAULT ''
);

CREATE INDEX items_parent ON items (parent_id);

CREATE TABLE comments (
  id serial PRIMARY KEY,
  item_id text NOT NULL REFERENCES items (id),
  author text NOT NULL REFERENCES people (id),
  text text NOT NULL,
  at bigint NOT NULL
);

CREATE INDEX comments_item ON comments (item_id);

CREATE TABLE statements (
  kind text NOT NULL CHECK (kind IN ('allow', 'assign', 'deny', 'exclude')),
  subject text NOT NULL,
  value text NOT NULL,
  place text COLLATE "C" NOT NULL,
  expires_at bigint,
  PRIMARY KEY (kind, subject, value, place)
);

CREATE INDEX statements_subject ON statements (subject, place);

CREATE INDEX statements_place ON statements (place);
