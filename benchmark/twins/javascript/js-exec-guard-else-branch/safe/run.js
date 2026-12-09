const { execSync } = require('child_process');
const ALLOWED = ['status', 'uptime'];

function run(req, res) {
  const cmd = req.query.cmd;
  if (ALLOWED.includes(cmd)) {
    res.send(execSync('svc ' + cmd));
  } else {
    res.send('no');
  }
}

module.exports = { run };
