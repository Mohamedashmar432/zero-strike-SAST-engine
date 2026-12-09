const ldap = require('ldapjs');
const client = ldap.createClient({ url: 'ldap://directory.example.invalid' });

function findUser(req, cb) {
  client.search('ou=people,dc=example,dc=invalid', { scope: 'sub', filter: `(uid=${req.body.user})` }, cb); // zs-expect: CWE-90
}

module.exports = { findUser };
