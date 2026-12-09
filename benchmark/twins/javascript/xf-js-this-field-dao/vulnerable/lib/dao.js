const { execSync } = require('child_process');

class Dao {
  run(cmd) {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  }
}

module.exports = Dao;
