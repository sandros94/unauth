import { PGlite } from "@electric-sql/pglite";
import { argon2Hash } from "unauth/argon2";
import { schema } from "./schema.ts";

export async function createLocalDatabase() {
  const db = new PGlite("memory://");
  await db.exec(schema);
  await db.query(
    `INSERT INTO people(name,member,password_hash)
    SELECT name,name<>'erin',$1 FROM unnest(ARRAY['alice','bob','carol','dave','erin','frank','grace','henry','irene','judy']) AS name`,
    [await argon2Hash("pw")],
  );
  await db.exec(`
    INSERT INTO teams VALUES ('staff'),('finance'),('design'),('hr');
    INSERT INTO memberships SELECT name,'staff' FROM people WHERE member;
    INSERT INTO memberships VALUES ('bob','finance'),('judy','design'),('irene','hr');
    INSERT INTO items VALUES
      ('acme','org',null,'Acme',''),('admin','area','acme','Administration',''),
      ('company','drive','acme','Company',''),('labs','drive','acme','Labs',''),
      ('ideas','file','labs','Ideas','A drive nobody else sees.'),
      ('plans','folder','company','Plans',''),('budget','file','plans','Budget 2027','Travel 12k, tools 30k.'),
      ('roadmap','file','plans','Roadmap','Q1: search. Q2: offline.'),
      ('design','folder','company','Design',''),('logo','file','design','Logo','A circle, then a square.'),
      ('brief','file','design','Brief','Make it calm.'),('drafts','folder','design','Drafts',''),
      ('sketch','file','drafts','Sketch','Three boxes.'),('hr','folder','company','HR',''),
      ('salaries','file','hr','Salaries','Confidential.'),('handbook','folder','hr','Handbook',''),
      ('policies','file','handbook','Policies','Be kind.');
    INSERT INTO rules(item,subject,kind,value) VALUES
      ('admin','user:alice','assign','org-admin'),('admin','user:grace','assign','org-admin'),
      ('admin','team:finance','assign','billing'),('acme','user:alice','assign','drive:manage'),
      ('company','user:alice','assign','manager'),('company','team:staff','assign','viewer'),
      ('plans','user:carol','assign','editor'),('plans','user:dave','assign','viewer'),
      ('roadmap','user:erin','assign','viewer'),('design','team:design','assign','editor'),
      ('brief','user:dave','assign','commenter'),('hr','team:hr','assign','editor'),
      ('hr','team:staff','exclude','file:read'),('handbook','team:staff','assign','viewer'),
      ('hr','user:henry','deny','file:read'),('labs','user:judy','assign','manager');
  `);
  return db;
}
