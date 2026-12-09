const { exec } = require('child_process');
const shellQuote = require('./quote');

function pingA(req, res) {
  let host = req.query.host;
  host = 'localhost';
  exec('ping -c 1 ' + host, (err, out) => res.send(out));
}

function pingB(req, res) {
  let target = 'localhost';
  exec('ping -c 1 ' + target, (err, out) => res.send(out));
  target = req.query.target;
  res.send(target);
}

module.exports = { pingA, pingB };
