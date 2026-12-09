const { exec } = require('child_process');

function ping(req, res) {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send(out)); // zs-expect: CWE-78 ZS-JS-191
}

module.exports = { ping };
