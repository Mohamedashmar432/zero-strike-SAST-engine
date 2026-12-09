import { Injectable } from '@nestjs/common';
import { RunDao } from './dao';

@Injectable()
export class Service {
  constructor(private readonly dao: RunDao) {}

  get(cmd: string): Buffer {
    return this.dao.run(cmd);
  }
}
