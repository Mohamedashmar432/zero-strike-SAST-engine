const express = require('express');
const mysql = require('mysql');
const Handler = require('./handler');

const app = express();
const pool = mysql.createPool({ host: 'db', database: 'shop' });
const handler = new Handler(pool);
app.get('/items', handler.show);
app.get('/count', (req, res) => {
  pool.query("SELECT COUNT(*) FROM items WHERE id = ?", [req.query.id], (e, rows) => res.json(rows));
});
app.listen(3000);
