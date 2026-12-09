const express = require('express');
const app = express();

app.get('/proxy', async (req, res) => {
  const r = await fetch(req.query.u); // zs-expect: CWE-918
  res.send(await r.text());
});
