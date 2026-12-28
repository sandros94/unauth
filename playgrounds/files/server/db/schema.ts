export const schema = `
CREATE TABLE revision (id boolean PRIMARY KEY DEFAULT true CHECK (id), version bigint NOT NULL DEFAULT 0);
INSERT INTO revision DEFAULT VALUES;
CREATE TABLE people (
  name text COLLATE "C" PRIMARY KEY CHECK (name ~ '^[a-z]{1,32}$'),
  member boolean NOT NULL,
  password_hash text NOT NULL
);
CREATE TABLE teams (id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[a-z]{1,32}$'));
CREATE TABLE memberships (
  person text REFERENCES people(name), team text REFERENCES teams(id), PRIMARY KEY(person,team)
);
CREATE TABLE items (
  id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[a-z0-9-]{1,36}$' AND id <> 'home'),
  kind text NOT NULL CHECK (kind IN ('org','area','drive','folder','file')),
  parent text REFERENCES items(id),
  name text NOT NULL,
  content text NOT NULL DEFAULT ''
);
CREATE INDEX children ON items(parent,id);
CREATE TABLE rules (
  item text REFERENCES items(id),
  subject text COLLATE "C",
  kind text CHECK (kind IN ('assign','exclude','deny')),
  value text,
  ends double precision CHECK (ends IS NULL OR (kind='assign' AND item NOT IN ('admin','acme'))),
  PRIMARY KEY(item,subject,kind,value)
);
CREATE INDEX shared ON rules(subject,item);
CREATE TABLE comments (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item text NOT NULL REFERENCES items(id),
  author text NOT NULL REFERENCES people(name),
  body text NOT NULL
);
CREATE INDEX conversation ON comments(item,id);

-- Walk only the requested ancestry. A move changes one edge. Rules stay on stable IDs.
CREATE FUNCTION facts(actor text, target text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH RECURSIVE chain AS (
    SELECT id,kind,parent,0 AS depth FROM items WHERE id=target
    UNION ALL
    SELECT i.id,i.kind,i.parent,c.depth+1 FROM chain c JOIN items i ON i.id=c.parent
  ), paths AS (
    SELECT id,string_agg('/'||kind||'='||id,'') OVER (ORDER BY depth DESC) AS place FROM chain
  ), relevant AS (
    SELECT r.kind,r.subject,r.value,p.place,r.ends AS "expiresAt"
    FROM paths p JOIN rules r ON r.item=p.id
    WHERE r.subject='user:'||actor OR r.subject IN (
      SELECT 'team:'||team FROM memberships WHERE person=actor
    )
  )
  SELECT jsonb_build_object('place',(SELECT place FROM paths WHERE id=target),
    'rules',coalesce((SELECT jsonb_agg(jsonb_strip_nulls(to_jsonb(r))) FROM relevant r),'[]'::jsonb))
$$;
`;
