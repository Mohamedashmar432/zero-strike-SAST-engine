function go(req, res) {
  const target = req.query.target;
  const prefix = req.query.prefix;
  if (!target.startsWith('/app/')) {
    return res.status(400).end();
  }
  res.redirect(target);
}

module.exports = { go };
