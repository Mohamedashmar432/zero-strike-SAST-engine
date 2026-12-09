import { Injectable } from '@nestjs/common';
import { execSync } from 'child_process';

@Injectable()
export class RunDao {
  run(cmd: string): Buffer {
    return execSync('svc ' + cmd);  // zs-expect: CWE-78
  }
}
