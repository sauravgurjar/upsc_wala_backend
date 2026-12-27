import { Controller, Get } from "@nestjs/common";
import { ApiProperty } from "@nestjs/swagger";
import { Endpoint } from "../../common/http";
import { Failure } from "../../common/security";
import { Db } from "../../infrastructure/db";
class Health {
  @ApiProperty() status!: string;
}
@Controller("health")
export class HealthController {
  constructor(private db: Db) {}
  @Get()
  @Endpoint("Process liveness", Health, { public: true })
  live() {
    return { status: "ok" };
  }
  @Get("ready")
  @Endpoint("Database readiness", Health, { public: true })
  async ready() {
    try {
      await this.db.ready();
      return this.live();
    } catch {
      throw new Failure("NOT_READY", "Service unavailable");
    }
  }
}
