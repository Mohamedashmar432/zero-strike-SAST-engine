const express = require('express');
const { runSvc } = require('./lib/run');
const app = express();

app.get('/x', (req, res) => {
  res.send(runSvc(req.query.cmd));
});
