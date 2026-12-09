const directory = require('./directory');

function findUser(req, cb) {
  directory.lookup('ou=people,dc=example,dc=invalid', { scope: 'sub', filter: `(uid=${req.body.user})` }, cb);
}

module.exports = { findUser };
