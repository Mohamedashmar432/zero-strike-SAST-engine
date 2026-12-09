const express = require('express');
const rows = require('./db');
const { find } = require('./lib/find');
const app = express();

app.get('/x', (req, res) => {
  rows.find(req.query.q);
  res.send(find(req.query.cmd));
});
