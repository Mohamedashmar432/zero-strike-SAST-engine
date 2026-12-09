function find(req, res, db) {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (err, rows) => res.json(rows)); // zs-expect: CWE-89 ZS-JS-192
}

module.exports = { find };
