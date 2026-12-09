const express = require('express');
const router = express.Router();

router.post('/login', (req, res) => {
  const next = req.query.next;
  return res.redirect(req.body.remember ? next : '/'); // zs-expect: CWE-601 ZS-JS-015
});

router.post('/switch', (req, res) => {
  const next = req.query.next;
  const dest = req.body.remember ? next : '/home';
  return res.redirect(dest); // zs-expect: CWE-601 ZS-JS-015
});

module.exports = router;
