// ZS-JS-191: child_process exec() with a command built from a real request source
const { exec } = require('child_process');

function ping(req, res) {
  const host = req.query.host;
  exec('ping -c 1 ' + host, function (err, stdout) { res.send(stdout); });
}
