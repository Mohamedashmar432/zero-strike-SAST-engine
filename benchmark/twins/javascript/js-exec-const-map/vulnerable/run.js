const { execSync } = require('child_process');
const MAP = { a: 'ls', b: 'uptime' };

function run(req, res) {
  const k = req.query.key;
  res.send(execSync(MAP[k] + ' ' + k)); // zs-expect: CWE-78
}

module.exports = { run };
