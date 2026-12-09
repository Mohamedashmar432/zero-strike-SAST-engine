import { z } from "zod";

// A string schema only checks the type: the content stays attacker-controlled.
const nameSchema = z.string().min(1).max(40);
const looseSchema = z.string().regex(/.*/);
const anySchema = z.object({ name: z.string() });

export function byName(req: any, res: any, db: any) {
  const name = nameSchema.parse(req.query.name);
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (err: any, rows: any) => res.json(rows)); // zs-expect: CWE-89 ZS-TS-192
}

export function byLoose(req: any, res: any, db: any) {
  const name = looseSchema.parse(req.query.name);
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (err: any, rows: any) => res.json(rows)); // zs-expect: CWE-89 ZS-TS-192
}

export function byObject(req: any, res: any, db: any) {
  const body = anySchema.parse(req.body);
  db.query("SELECT * FROM users WHERE name = '" + body.name + "'", (err: any, rows: any) => res.json(rows)); // zs-expect: CWE-89 ZS-TS-192
}
