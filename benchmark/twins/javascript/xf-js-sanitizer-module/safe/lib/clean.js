const shellEscape = require('shell-escape');

module.exports = { clean: (s) => shellEscape([s]) };
