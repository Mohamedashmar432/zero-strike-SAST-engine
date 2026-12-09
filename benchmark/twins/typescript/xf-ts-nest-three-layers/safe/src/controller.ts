import { Controller, Get, Query } from '@nestjs/common';
import { Service } from './service';

@Controller('x')
export class XController {
  constructor(private readonly svc: Service) {}

  @Get()
  list(@Query('cmd') cmd: string) {
    return this.svc.get('status');
  }
}
