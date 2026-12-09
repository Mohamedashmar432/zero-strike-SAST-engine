import * as yauzl from 'yauzl';
import { logger } from './logger';

export function outputPath(dest: string, entry: yauzl.Entry): string {
  return logger.describe(dest, entry.fileName);
}
