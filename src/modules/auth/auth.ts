import { Injectable } from "@nestjs/common";
import { Db, audit } from "../../infrastructure/db";
import { Failure, normalize } from "../../common/security";
import { Accounts, Identity } from "../users/accounts";
import { GoogleProvider } from "../../infrastructure/providers";
import { OtpRepository } from "./otp";
import { Sessions } from "../sessions/sessions";
@Injectable()
export class Auth {
  constructor(
    private db: Db,
    private accounts: Accounts,
    private google: GoogleProvider,
    private otp: OtpRepository,
    private sessions: Sessions,
  ) {}
  email(email: string, code: string, device: string) {
    return this.login(
      { provider: "EMAIL", email, subject: normalize(email) },
      device,
      code,
    );
  }
  async signInGoogle(token: string, device: string, code?: string) {
    const identity = await this.google.verify(token).catch(async () => {
      await audit(this.db, "GOOGLE_FAILED");
      throw new Failure("INVALID_GOOGLE_TOKEN");
    });
    return this.login(identity, device, code);
  }
  private async login(identity: Identity, device: string, code?: string) {
    const result = await this.db.$transaction(async (tx) => {
      if (
        code !== undefined &&
        !(await this.otp.consume(tx, normalize(identity.email), code))
      ) {
        await audit(tx, "OTP_FAILED");
        return new Failure(
          "INVALID_OR_EXPIRED_OTP",
          "The verification code is invalid or expired",
        );
      }
      const user = await this.accounts.resolve(
        tx,
        identity,
        identity.provider === "GOOGLE" && code !== undefined,
      );
      if (!user) {
        await audit(tx, "LOGIN_DENIED");
        return new Failure(
          "IDENTITY_UNAVAILABLE",
          "Sign in with your original method or verify both identities",
        );
      }
      return this.sessions.open(tx, user, device);
    });
    if (result instanceof Failure) throw result;
    return result;
  }
}
