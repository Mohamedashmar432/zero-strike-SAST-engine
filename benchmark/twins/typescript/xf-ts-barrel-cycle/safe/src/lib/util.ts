import { runSvc } from './index';

export function runTwice(cmd: string): void {
  runSvc(cmd);
  runSvc(cmd);
}
