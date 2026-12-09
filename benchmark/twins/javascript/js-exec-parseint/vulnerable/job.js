const child_process = require('child_process');

function tail(req, res) {
  const lines = req.query.lines;
  const out = child_process.execSync('tail -n ' + lines + ' /var/log/app.log'); // zs-expect: CWE-78
  res.send(out);
}

module.exports = { tail };
