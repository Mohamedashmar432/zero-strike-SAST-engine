const { execSync } = require('child_process');
const ALLOWED = ['status', 'uptime', 'whoami'];

function run(req, res) {
  const cmd = req.query.cmd;
  res.send(execSync('svc ' + cmd)); // zs-expect: CWE-78
}

module.exports = { run, ALLOWED };
