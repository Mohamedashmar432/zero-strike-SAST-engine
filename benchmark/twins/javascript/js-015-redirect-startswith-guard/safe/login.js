const express = require('express');
const router = express.Router();

router.get('/go', (req, res) => {
  const url = req.query.url;
  if (!url.startsWith('/app/')) {
    return res.status(400).send('bad');
  }
  res.redirect(url);
});

module.exports = router;
