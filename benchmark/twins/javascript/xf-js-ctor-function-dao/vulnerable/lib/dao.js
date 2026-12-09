const { execSync } = require('child_process');

function RunDao() {
  this.run = (cmd) => {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  };
}

module.exports = RunDao;
