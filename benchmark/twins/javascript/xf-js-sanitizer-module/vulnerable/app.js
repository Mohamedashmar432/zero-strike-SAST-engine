const express = require('express');
const { clean } = require('./lib/clean');
const { execSync } = require('child_process');
const app = express();

app.get('/x', (req, res) => {
  res.send(execSync('svc ' + clean(req.query.cmd)));  // zs-expect: CWE-78
});
