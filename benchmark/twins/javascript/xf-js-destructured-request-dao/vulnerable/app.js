const express = require('express');
const Handler = require('./handler');

const app = express();
const handler = new Handler(require('./db'));
app.post('/lookup', handler.lookup);
app.listen(3000);
