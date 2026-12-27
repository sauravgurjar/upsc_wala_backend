import { Global, Injectable, Module, OnModuleDestroy } from "@nestjs/common";
import { Prisma, PrismaClient } from "@prisma/client";
import { PrismaPg } from "@prisma/adapter-pg";
import { env } from "../config/env";
import { after, mac } from "../common/security";
export type Tx = Prisma.TransactionClient;
export async function lock(tx: Tx, key: string) {
  await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${key},0))`;
}
export function audit(tx: Tx, action: string, userId?: string) {
  return tx.auditLog.create({ data: { action, userId } });
}
@Injectable()
export class Db extends PrismaClient implements OnModuleDestroy {
  constructor() {
    super({
      adapter: new PrismaPg({
        connectionString: env.DATABASE_URL,
        max: env.POOL_SIZE,
        connectionTimeoutMillis: 8000,
        idleTimeoutMillis: 30000,
      }),
      log: [],
    });
  }
  async onModuleDestroy() {
    await this.$disconnect();
  }
  async ready() {
    await this.user.findFirst({ select: { id: true } });
  }
  async allow(scope: string, ip: string, limit: number) {
    const key = mac(scope + ":" + ip);
    const [row] = await this.$queryRaw<
      { hits: number }[]
    >`INSERT INTO "RateLimit" AS r ("key",hits,"expiresAt") VALUES (${key},1,now()+interval '1 minute')
 ON CONFLICT ("key") DO UPDATE SET hits=CASE WHEN r."expiresAt"<=now() THEN 1 ELSE r.hits+1 END,
 "expiresAt"=CASE WHEN r."expiresAt"<=now() THEN excluded."expiresAt" ELSE r."expiresAt" END RETURNING hits`;
    return row.hits <= limit;
  }
  async cleanup() {
    await this.$transaction([
      this.rateLimit.deleteMany({ where: { expiresAt: { lt: new Date() } } }),
      this.otpChallenge.deleteMany({
        where: { createdAt: { lt: after(-3600) } },
      }),
      this.session.deleteMany({ where: { expiresAt: { lt: new Date() } } }),
      this.auditLog.deleteMany({
        where: { createdAt: { lt: after(-90 * 86400) } },
      }),
    ]);
  }
}
@Global()
@Module({ providers: [Db], exports: [Db] })
export class DatabaseModule {}
