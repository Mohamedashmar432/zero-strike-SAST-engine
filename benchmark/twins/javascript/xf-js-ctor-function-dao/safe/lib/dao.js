const { execSync } = require('child_process');

function RunDao() {
  this.run = (cmd) => {
    return execSync('svc ' + cmd);
  };
}

module.exports = RunDao;
