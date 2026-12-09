const { execSync } = require('child_process');

class Repo {
  run(cmd) {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  }
}

function createRepo() {
  return new Repo();
}

module.exports = { createRepo };
