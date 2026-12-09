const express = require('express');
const RunDao = require('./lib/dao');
const app = express();

app.get('/x', (req, res) => {
  const dao = new RunDao();
  res.send(dao.run(req.query.cmd));
});
