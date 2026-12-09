import { directory } from './directory';

export function findUser(req: any, cb: (err: Error | null, res: unknown) => void): void {
  directory.lookup('ou=people,dc=example,dc=invalid', { scope: 'sub', filter: `(uid=${req.body.user})` }, cb);
}
