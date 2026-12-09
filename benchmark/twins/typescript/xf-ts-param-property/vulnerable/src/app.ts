import express from 'express';
import { RunDao } from './dao';
import { Service } from './service';

const app = express();

app.get('/x', (req, res) => {
  const svc = new Service(new RunDao());
  res.send(svc.get(req.query.cmd as string));
});
