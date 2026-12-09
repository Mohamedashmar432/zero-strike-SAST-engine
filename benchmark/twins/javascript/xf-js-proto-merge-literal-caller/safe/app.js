const express = require('express');
const { deepMerge } = require('./lib/merge');
const app = express();
const base = { theme: 'light' };
const overrides = { theme: 'dark', nested: { dense: true } };

app.get('/config', (req, res) => {
  res.json(deepMerge(base, overrides));
});
