const { execSync } = require('child_process');

function wrap(x) {
  return x;
}

function run(req, res) {
  const c = wrap(req.query.cmd);
  res.send(execSync(c)); // zs-expect: CWE-78
}

module.exports = { run };
