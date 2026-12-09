const express = require('express');
const { deepMerge } = require('./lib/merge');
const app = express();
const defaults = { theme: 'light' };

app.post('/settings', (req, res) => {
  const merged = deepMerge(defaults, req.body);
  res.json(merged);
});
