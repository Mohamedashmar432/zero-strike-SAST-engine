import { execSync } from 'child_process';

export class RunDao {
  run(cmd: string): Buffer {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  }
}
