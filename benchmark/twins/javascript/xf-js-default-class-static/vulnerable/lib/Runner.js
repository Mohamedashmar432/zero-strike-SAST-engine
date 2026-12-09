import { execSync } from 'child_process';

export default class Runner {
  static run(cmd) {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  }
}
