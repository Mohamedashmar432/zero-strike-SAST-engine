const yauzl = require('yauzl');
const logger = require('./logger');

function outputPath(dest, entry) {
  return logger.describe(dest, entry.fileName);
}

module.exports = { outputPath, yauzl };
