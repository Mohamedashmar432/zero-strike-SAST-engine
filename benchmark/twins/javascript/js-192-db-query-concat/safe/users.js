function find(req, res, db) {
  const name = req.query.name;
  db.query('SELECT * FROM users WHERE name = ?', [name], (err, rows) => res.json(rows));
}

module.exports = { find };
