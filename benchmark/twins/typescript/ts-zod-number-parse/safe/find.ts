import { z } from "zod";

const idSchema = z.number().int();
const roleSchema = z.enum(["admin", "member"]);

export function find(req: any, res: any, db: any) {
  const id = idSchema.parse(req.query.id);
  db.query("SELECT * FROM users WHERE id = " + id, (err: any, rows: any) => res.json(rows));
}

export function byRole(req: any, res: any, db: any) {
  const role = roleSchema.parse(req.query.role);
  db.query("SELECT * FROM users WHERE role = '" + role + "'", (err: any, rows: any) => res.json(rows));
}

export function inline(req: any, res: any, db: any) {
  const n = z.number().parse(req.query.n);
  db.query("SELECT * FROM users LIMIT " + n, (err: any, rows: any) => res.json(rows));
}
