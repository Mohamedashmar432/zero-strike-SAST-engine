import * as path from 'path';
import * as yauzl from 'yauzl';

export function outputPath(dest: string, entry: yauzl.Entry): string {
  return path.join(dest, entry.fileName); // zs-expect: CWE-22
}
