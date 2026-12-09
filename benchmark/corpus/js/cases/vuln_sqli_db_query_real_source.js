// ZS-JS-192: .query() on a db-like receiver with a query built from a real request source
function find(req, res, db) {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'", function (err, rows) { res.json(rows); });
}
