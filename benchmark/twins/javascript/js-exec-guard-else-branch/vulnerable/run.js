const { execSync } = require('child_process');
const ALLOWED = ['status', 'uptime'];

function run(req, res) {
  const cmd = req.query.cmd;
  if (ALLOWED.includes(cmd)) {
    res.send('ok');
  } else {
    res.send(execSync('svc ' + cmd)); // zs-expect: CWE-78
  }
}

module.exports = { run };
