const express = require('express');
const app = express();

app.get('/proxy', async (req, res) => {
  const t = req.query.t;
  const r = await fetch(location.origin + "/api?t=" + t);
  res.send(await r.text());
});
