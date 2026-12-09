const { execSync } = require('child_process');

exports.find = function (cmd) {
  return execSync('svc ' + cmd);
};
