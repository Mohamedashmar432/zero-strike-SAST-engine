const express = require('express');
const app = express();

app.get('/x', (req, res) => {
  const m = require(req.query.mod);
  res.send(m.run(req.query.cmd));
});
