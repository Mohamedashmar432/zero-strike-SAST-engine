import { execSync } from 'child_process';

export function runSvc(cmd: string): Buffer {
  return execSync('svc ' + cmd);  // zs-expect: CWE-78
}
