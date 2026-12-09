const { execSync } = require('child_process');

class Dao {
  run(cmd) {
    return execSync('svc ' + cmd);
  }
}

module.exports = Dao;
