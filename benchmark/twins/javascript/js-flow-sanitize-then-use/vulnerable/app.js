const { exec } = require('child_process');
const shellQuote = require('./quote');

function ping(req, res) {
  let host = req.query.host;
  host = encodeURIComponent(host);
  exec('ping -c 1 ' + host, (err, out) => res.send(out)); // zs-expect: CWE-78 ZS-JS-191
  host = req.query.other;
  res.send(host);
}

module.exports = { ping };
