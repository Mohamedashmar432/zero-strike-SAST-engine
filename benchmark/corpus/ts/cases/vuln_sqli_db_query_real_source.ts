// ZS-TS-192: .query() on a db-like receiver with a query built from a real request source
export function find(req: any, res: any, db: any) {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (err: any, rows: any) => res.json(rows));
}
