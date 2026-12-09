const { execSync } = require('child_process');

class Repo {
  run(cmd) {
    return execSync('svc ' + cmd);
  }
}

function createRepo() {
  return new Repo();
}

module.exports = { createRepo };
