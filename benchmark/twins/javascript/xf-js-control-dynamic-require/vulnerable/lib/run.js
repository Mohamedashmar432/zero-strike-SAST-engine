const { execSync } = require('child_process');

function runSvc(cmd) {
  return execSync('svc ' + cmd);  // zs-expect: CWE-78
}

module.exports = { run: runSvc };
