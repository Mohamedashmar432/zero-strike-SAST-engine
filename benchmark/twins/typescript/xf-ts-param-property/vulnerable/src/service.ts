import { RunDao } from './dao';

export class Service {
  constructor(private readonly dao: RunDao) {}

  get(cmd: string): Buffer {
    return this.dao.run(cmd);
  }
}
