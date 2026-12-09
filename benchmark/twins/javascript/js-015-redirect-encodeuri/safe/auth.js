function requireLogin(req, res, next) {
  if (req.session && req.session.user) return next();
  const back = req.query.next;
  res.redirect('/login?r=' + encodeURIComponent(back));
}

module.exports = { requireLogin };
