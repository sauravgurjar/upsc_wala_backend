import { OAuth2Client } from "google-auth-library";
import { Resend } from "resend";
import nodemailer from "nodemailer";
import { isEmail } from "class-validator";
import { env } from "../config/env";
import { Failure } from "../common/security";
import type { Identity } from "../modules/users/accounts";
export abstract class GoogleProvider {
  abstract verify(token: string): Promise<Identity>;
}
export class Google extends GoogleProvider {
  private client = new OAuth2Client();
  async verify(idToken: string): Promise<Identity> {
    try {
      const ticket = await this.client.verifyIdToken({
        idToken,
        audience: env.GOOGLE_CLIENT_ID,
      });
      const p = ticket.getPayload();
      if (
        !p ||
        !p.sub ||
        !p.email ||
        !isEmail(p.email) ||
        p.email_verified !== true ||
        p.aud !== env.GOOGLE_CLIENT_ID ||
        !["accounts.google.com", "https://accounts.google.com"].includes(
          p.iss,
        ) ||
        !(p.exp > Date.now() / 1000) ||
        "nonce" in p
      )
        throw Error();
      return {
        provider: "GOOGLE",
        email: p.email,
        subject: p.sub,
        name: p.name?.slice(0, 100),
        avatarUrl: p.picture?.startsWith("https://") ? p.picture : undefined,
      };
    } catch {
      throw new Failure("INVALID_GOOGLE_TOKEN");
    }
  }
}
export abstract class MailProvider {
  abstract send(to: string, code: string): Promise<void>;
}
function message(to: string, code: string) {
  const text =
    "Your verification code is " +
    code +
    ". It expires in five minutes. Never share this code. If you did not request it, ignore this email.";
  return {
    from: env.FROM_EMAIL,
    to,
    subject: "Your sign-in verification code",
    text,
    html: `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="background:#f3f6fa;padding:3%;font:16px Arial;color:#132c45"><main style="max-width:460px;margin:auto;background:white;padding:6%;border-radius:16px"><h2>Verify your email</h2><p>Enter this code within five minutes to sign in or connect your account.</p><strong style="font-size:30px;letter-spacing:5px;color:#006959">${code}</strong><p>Never share this code. If you didn’t request it, ignore this email.</p></main></body></html>`,
  };
}
export class ResendMail extends MailProvider {
  private client = new Resend(env.RESEND_API_KEY);
  async send(to: string, code: string) {
    const result = await this.client.emails.send(message(to, code));
    if (result.error) throw Error();
  }
}
export class LocalMail extends MailProvider {
  private client = nodemailer.createTransport({
    host: env.SMTP_HOST,
    port: 1025,
    ignoreTLS: true,
  });
  async send(to: string, code: string) {
    await this.client.sendMail(message(to, code));
  }
}
