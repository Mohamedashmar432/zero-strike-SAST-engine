import * as ldap from 'ldapjs';

const client = ldap.createClient({ url: 'ldap://directory.example.invalid' });

export function findUser(req: any, cb: (err: Error | null, res: unknown) => void): void {
  client.search('ou=people,dc=example,dc=invalid', { scope: 'sub', filter: `(uid=${req.body.user})` }, cb); // zs-expect: CWE-90
}
