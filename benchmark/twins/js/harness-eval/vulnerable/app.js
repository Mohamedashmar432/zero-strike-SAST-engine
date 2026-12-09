const express = require('express');
const app = express();
app.get('/calc', (req, res) => {
  const out = eval(req.query.expr); // zs-expect: CWE-94 ZS-JS-001
  res.send(String(out));
});
