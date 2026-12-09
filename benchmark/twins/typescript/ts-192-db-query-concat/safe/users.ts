export function find(req: any, res: any, db: any) {
  const name = req.query.name;
  db.query('SELECT * FROM users WHERE name = ?', [name], (err: any, rows: any) => res.json(rows));
}
