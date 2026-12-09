const express = require('express');
const router = express.Router();

router.get('/go', (req, res) => {
  const url = req.query.url;
  res.redirect(url); // zs-expect: CWE-601
});

module.exports = router;
