const express = require('express');
const Service = require('./lib/service');
const app = express();

app.get('/x', (req, res) => {
  const svc = new Service();
  res.send(svc.get(req.query.cmd));
});
