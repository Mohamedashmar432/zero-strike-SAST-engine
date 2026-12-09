const child_process = require('child_process');

function tail(req, res) {
  const lines = parseInt(req.query.lines, 10);
  const out = child_process.execSync('tail -n ' + lines + ' /var/log/app.log');
  res.send(out);
}

module.exports = { tail };
