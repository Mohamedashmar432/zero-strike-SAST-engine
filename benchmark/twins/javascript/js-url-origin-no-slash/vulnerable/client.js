const express = require('express');
const app = express();

app.get('/proxy', async (req, res) => {
  const t = req.query.t;
  const r = await fetch(location.origin + t); // zs-expect: CWE-918
  res.send(await r.text());
});
