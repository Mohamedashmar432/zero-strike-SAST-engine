const { exec } = require('child_process');
const shellQuote = require('./quote');

function pingA(req, res) {
  let host = 'localhost';
  host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send(out)); // zs-expect: CWE-78 ZS-JS-191
}

module.exports = { pingA };
