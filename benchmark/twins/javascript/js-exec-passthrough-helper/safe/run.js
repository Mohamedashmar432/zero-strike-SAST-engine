const { execSync } = require('child_process');

function wrap(x) {
  return x;
}

function run(req, res) {
  const c = wrap('uptime');
  res.send(execSync(c));
}

module.exports = { run };
