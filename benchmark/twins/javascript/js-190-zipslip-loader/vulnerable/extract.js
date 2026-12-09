const path = require('path');
const yauzl = require('yauzl');

function outputPath(dest, entry) {
  return path.join(dest, entry.fileName); // zs-expect: CWE-22
}

module.exports = { outputPath, yauzl };
