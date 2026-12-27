import { createHmac, createHash, randomBytes } from "node:crypto";
import { env } from "../config/env";
export class Failure extends Error {
  constructor(
    readonly code: string,
    message = "Authentication failed",
  ) {
    super(message);
  }
}
export const normalize = (email: string) => email.trim().toLowerCase();
export const mac = (value: string) =>
  createHmac("sha256", env.OTP_SECRET).update(value).digest("hex");
export const hash = (value: string) =>
  createHash("sha256").update(value).digest("hex");
export const opaque = () => randomBytes(48).toString("base64url");
export const after = (seconds: number) => new Date(Date.now() + seconds * 1000);
