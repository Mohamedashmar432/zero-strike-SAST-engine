const express = require('express');
const router = express.Router();

router.post('/login', (req, res) => {
  const user = req.body.account;
  // Both destinations are fixed paths; the condition only picks one.
  return res.redirect(user.isAdmin ? '/benefits' : '/dashboard');
});

router.post('/switch', (req, res) => {
  const user = req.body.account;
  const dest = user.isAdmin ? '/admin' : '/home';
  return res.redirect(dest);
});

module.exports = router;
