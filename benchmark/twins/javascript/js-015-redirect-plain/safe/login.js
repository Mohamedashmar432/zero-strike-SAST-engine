const express = require('express');
const router = express.Router();

router.get('/go', (req, res) => {
  const url = '/home';
  res.redirect(url);
});

module.exports = router;
