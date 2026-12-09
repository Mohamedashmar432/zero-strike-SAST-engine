const express = require('express');
const { createRepo } = require('./lib/repo');
const app = express();

app.get('/x', (req, res) => {
  const repo = createRepo();
  res.send(repo.run(req.query.cmd));
});
