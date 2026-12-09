const { exec } = require('child_process');

function ping(req, res) {
  const count = parseInt(req.query.count, 10);
  exec('ping -c ' + count + ' 127.0.0.1', (err, out) => res.send(out));
}

module.exports = { ping };
