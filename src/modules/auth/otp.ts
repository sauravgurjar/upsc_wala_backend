import { Injectable } from "@nestjs/common";
import { randomInt, randomUUID, timingSafeEqual } from "node:crypto";
import { Db, Tx, audit, lock } from "../../infrastructure/db";
import { after, mac, normalize, Failure } from "../../common/security";
import { MailProvider } from "../../infrastructure/providers";
export const generateCode = () =>
  randomInt(1000000).toString().padStart(6, "0");
@Injectable()
export class OtpRepository {
  constructor(private db: Db) {}
  async reserve(normalizedEmail: string, code: string, id: string) {
    return this.db.$transaction(async (tx) => {
      await lock(tx, "otp:" + normalizedEmail);
      const recent = await tx.otpChallenge.findMany({
        where: { normalizedEmail, createdAt: { gt: after(-3600) } },
        orderBy: { createdAt: "desc" },
        take: 5,
        select: { createdAt: true },
      });
      if (recent.length === 5 || recent[0]?.createdAt > after(-60))
        return false;
      await tx.otpChallenge.updateMany({
        where: { normalizedEmail, consumedAt: null, invalidatedAt: null },
        data: { invalidatedAt: new Date() },
      });
      await tx.otpChallenge.create({
        data: {
          normalizedEmail,
          id,
          codeHash: mac(id + ":" + code),
          expiresAt: after(300),
        },
      });
      return true;
    });
  }
  async invalidate(id: string) {
    await this.db.otpChallenge.update({
      where: { id },
      data: { invalidatedAt: new Date() },
    });
    await audit(this.db, "DELIVERY_FAILURE");
  }
  async consume(tx: Tx, normalizedEmail: string, code: string) {
    await lock(tx, "otp:" + normalizedEmail);
    const challenge = await tx.otpChallenge.findFirst({
      where: {
        normalizedEmail,
        purpose: "EMAIL_PROOF",
        consumedAt: null,
        invalidatedAt: null,
        expiresAt: { gt: new Date() },
        attempts: { lt: 5 },
      },
    });
    if (!challenge) return false;
    const { id, codeHash } = challenge;
    const valid = timingSafeEqual(
      Buffer.from(codeHash),
      Buffer.from(mac(id + ":" + code)),
    );
    await tx.otpChallenge.update({
      where: { id },
      data: valid ? { consumedAt: new Date() } : { attempts: { increment: 1 } },
    });
    return valid;
  }
}
@Injectable()
export class OtpService {
  constructor(
    private repo: OtpRepository,
    private mail: MailProvider,
  ) {}
  async send(email: string) {
    const normalizedEmail = normalize(email);
    const code = generateCode(),
      id = randomUUID();
    const issued = await this.repo.reserve(normalizedEmail, code, id);
    if (issued)
      try {
        await this.mail.send(normalizedEmail, code);
      } catch {
        await this.repo.invalidate(id);
        throw new Failure("DELIVERY_UNAVAILABLE", "Email delivery unavailable");
      }
  }
}
