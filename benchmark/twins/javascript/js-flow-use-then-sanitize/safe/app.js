const { exec } = require('child_process');
const shellQuote = require('./quote');

function ping(req, res) {
  let host = req.query.host;
  host = shellQuote(host);
  exec('ping -c 1 ' + host, (err, out) => res.send(out));
}

module.exports = { ping };
