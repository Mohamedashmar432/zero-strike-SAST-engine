const express = require('express');
const app = express();
app.use(express.json());

const BLOCKED = ['__proto__', 'constructor', 'prototype'];

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (BLOCKED.includes(key)) continue;
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

const defaults = { theme: 'light' };

app.post('/settings', (req, res) => {
  res.json(deepMerge(defaults, req.body));
});
