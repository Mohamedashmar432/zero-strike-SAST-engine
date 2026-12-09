export function find(req: any, res: any, db: any) {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (err: any, rows: any) => res.json(rows)); // zs-expect: CWE-89 ZS-TS-192
}
