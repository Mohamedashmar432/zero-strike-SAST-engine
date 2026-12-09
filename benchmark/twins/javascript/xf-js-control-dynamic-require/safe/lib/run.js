const { execSync } = require('child_process');

function runSvc(cmd) {
  return execSync('svc ' + cmd);
}

module.exports = { run: runSvc };
