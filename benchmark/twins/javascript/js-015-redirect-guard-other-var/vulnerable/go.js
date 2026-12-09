function go(req, res) {
  const target = req.query.target;
  const prefix = req.query.prefix;
  if (!prefix.startsWith('/app/')) {
    return res.status(400).end();
  }
  res.redirect(target); // zs-expect: CWE-601
}

module.exports = { go };
