import { Injectable } from "@nestjs/common";
import { Provider, User } from "@prisma/client";
import { Db, Tx, lock, audit } from "../../infrastructure/db";
import { normalize } from "../../common/security";
export interface Identity {
  provider: Provider;
  subject: string;
  email: string;
  name?: string;
  avatarUrl?: string;
}
export function profile({ id, email, name, avatarUrl, role }: User) {
  return { id, email, name, avatarUrl, role };
}
@Injectable()
export class Accounts {
  constructor(private db: Db) {}
  update(id: string, name: string) {
    return this.db.user
      .update({ where: { id, status: "ACTIVE" }, data: { name } })
      .then(profile);
  }
  async resolve(tx: Tx, identity: Identity, link: boolean) {
    const {
      provider,
      subject: providerUserId,
      email,
      name,
      avatarUrl,
    } = identity;
    const normalizedEmail = normalize(email);
    if (provider === "GOOGLE") await lock(tx, "google:" + providerUserId);
    await lock(tx, "account:" + normalizedEmail);
    const known = await tx.authIdentity.findUnique({
      where: { provider_providerUserId: { provider, providerUserId } },
      include: { user: true },
    });
    const owner = await tx.user.findUnique({
      where: { normalizedEmail },
      include: { identities: true },
    });
    if (link) {
      // Both fresh proofs must match the same existing account.
      if (
        !owner ||
        owner.status !== "ACTIVE" ||
        (known && known.userId !== owner.id)
      )
        return null;
      // A denial commits the OTP attempt. Validate every binding before writing any.
      const requested = { EMAIL: normalizedEmail, GOOGLE: providerUserId };
      if (
        owner.identities.some((i) => requested[i.provider] !== i.providerUserId)
      )
        return null;
      const missing = (["EMAIL", "GOOGLE"] as const).filter(
        (kind) => !owner.identities.some((i) => i.provider === kind),
      );
      if (missing.length)
        await tx.authIdentity.createMany({
          data: missing.map((kind) => ({
            userId: owner.id,
            provider: kind,
            providerUserId: requested[kind],
          })),
        });
      await audit(tx, "LINK", owner.id);
    } else if (!known) {
      if (owner) return null;
      const created = await tx.user.create({
        data: {
          email,
          normalizedEmail,
          name,
          avatarUrl,
          emailVerifiedAt: new Date(),
          lastLoginAt: new Date(),
          identities: { create: { provider, providerUserId } },
        },
      });
      await audit(tx, "REGISTER", created.id);
      return created;
    }
    const user = known?.user ?? owner;
    if (!user || user.status !== "ACTIVE") return null;
    return tx.user.update({
      where: { id: user.id, status: "ACTIVE" },
      data: { lastLoginAt: new Date() },
    });
  }
}
