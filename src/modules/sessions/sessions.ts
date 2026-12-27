import { Injectable } from "@nestjs/common";
import { JwtService } from "@nestjs/jwt";
import type { User, Session } from "@prisma/client";
import { Tx, audit } from "../../infrastructure/db";
import { env } from "../../config/env";
import { after, Failure, hash, opaque } from "../../common/security";
import { profile } from "../users/accounts";
import { SessionRepository } from "./repository";
export interface Principal {
  sub: string;
  sid: string;
}
@Injectable()
export class Sessions {
  constructor(
    private repo: SessionRepository,
    private jwt: JwtService,
  ) {}
  async open(tx: Tx, user: User, device: string) {
    const session = await this.repo.create(
      tx,
      user.id,
      device,
      after(env.REFRESH_SECONDS),
    );
    await audit(tx, "LOGIN", user.id);
    return this.issue(tx, user, session);
  }
  private async issue(tx: Tx, user: User, session: Session, previous?: string) {
    const refresh = opaque();
    await this.repo.saveToken(tx, session, hash(refresh), previous);
    const expiresIn = env.ACCESS_SECONDS;
    const accessToken = this.jwt.sign(
      { sub: user.id, sid: session.id },
      {
        secret: env.JWT_SECRET,
        algorithm: "HS256",
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE,
        expiresIn,
      },
    );
    return {
      refresh,
      expiresAt: session.expiresAt,
      data: { user: profile(user), accessToken, expiresIn },
    };
  }
  async authenticate(token: string) {
    let p: Principal & { exp: number };
    try {
      p = this.jwt.verify<Principal & { exp: number }>(token, {
        secret: env.JWT_SECRET,
        algorithms: ["HS256"],
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE,
      });
      if (!p.sub || !p.sid || !p.exp) throw Error();
    } catch {
      throw new Failure("UNAUTHORIZED");
    }
    const session = await this.repo.find(p);
    if (session) return { sid: p.sid, sub: p.sub, user: profile(session.user) };
    throw new Failure("UNAUTHORIZED");
  }
  async rotate(raw?: string) {
    if (!raw || typeof raw !== "string") throw new Failure("INVALID_SESSION");
    const result = await this.repo.rotate(hash(raw), (tx, session, previous) =>
      this.issue(tx, session.user, session, previous),
    );
    // Reject only after the reuse revocation commits.
    if (!result) throw new Failure("INVALID_SESSION");
    return result;
  }
  list(p: Principal) {
    return this.repo.list(p);
  }
  revoke(sub: string, id?: string) {
    return this.repo.revoke(sub, id);
  }
}
