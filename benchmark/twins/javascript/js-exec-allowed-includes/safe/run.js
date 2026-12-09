const { execSync } = require('child_process');
const ALLOWED = ['status', 'uptime', 'whoami'];

function run(req, res) {
  const cmd = req.query.cmd;
  if (!ALLOWED.includes(cmd)) {
    return res.status(400).send('no');
  }
  res.send(execSync('svc ' + cmd));
}

module.exports = { run, ALLOWED };
