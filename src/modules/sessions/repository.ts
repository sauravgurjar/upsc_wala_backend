import { Injectable } from "@nestjs/common";
import type { Session } from "@prisma/client";
import { Db, Tx, audit, lock } from "../../infrastructure/db";
import type { Principal } from "./sessions";
const active = () => ({ expiresAt: { gt: new Date() }, revokedAt: null });
@Injectable()
export class SessionRepository {
  constructor(private db: Db) {}
  create(tx: Tx, userId: string, device: string, expiresAt: Date) {
    return tx.session.create({ data: { userId, device, expiresAt } });
  }
  async saveToken(
    tx: Tx,
    session: Session,
    tokenHash: string,
    previous?: string,
  ) {
    const token = await tx.refreshToken.create({
      data: {
        sessionId: session.id,
        tokenHash,
        expiresAt: session.expiresAt,
      },
    });
    if (previous)
      await tx.refreshToken.update({
        where: { id: previous },
        data: { usedAt: new Date(), replacedById: token.id },
      });
  }
  find(p: Principal) {
    return this.db.session.findFirst({
      where: {
        id: p.sid,
        userId: p.sub,
        ...active(),
        user: { status: "ACTIVE" },
      },
      include: { user: true },
    });
  }
  async rotate<T>(
    tokenHash: string,
    issue: (
      tx: Tx,
      session: Session & { user: import("@prisma/client").User },
      previous: string,
    ) => Promise<T>,
  ) {
    return this.db.$transaction(async (tx) => {
      await lock(tx, "rotate:" + tokenHash);
      const token = await tx.refreshToken.findUnique({ where: { tokenHash } });
      if (!token || token.revokedAt || token.expiresAt <= new Date())
        return null;
      const session = await tx.session.findFirst({
        where: { id: token.sessionId, ...active(), user: { status: "ACTIVE" } },
        include: { user: true },
      });
      if (!session) return null;
      if (token.usedAt) {
        await this.close(tx, session.userId, session.id, "REFRESH_REUSE");
        return null;
      }
      const changed = await tx.session.updateMany({
        where: { id: session.id, ...active() },
        data: { lastUsedAt: new Date() },
      });
      if (!changed.count) return null;
      await audit(tx, "ROTATE", session.userId);
      return issue(tx, session, token.id);
    });
  }
  list({ sub }: Principal) {
    return this.db.session.findMany({
      where: { userId: sub, ...active() },
      select: {
        id: true,
        device: true,
        createdAt: true,
        lastUsedAt: true,
        expiresAt: true,
      },
      orderBy: { lastUsedAt: "desc" },
    });
  }
  revoke(sub: string, id?: string) {
    return this.db.$transaction((tx) =>
      this.close(tx, sub, id, id ? "REVOKE" : "LOGOUT_ALL"),
    );
  }
  private async close(
    tx: Tx,
    userId: string,
    id: string | undefined,
    action: string,
  ) {
    const revokedAt = new Date();
    const where = { userId, id };
    await tx.session.updateMany({
      where: { ...where, revokedAt: null },
      data: { revokedAt },
    });
    await tx.refreshToken.updateMany({
      where: { session: where, revokedAt: null },
      data: { revokedAt },
    });
    await audit(tx, action, userId);
  }
}
