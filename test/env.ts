import { randomBytes } from "node:crypto";
Object.assign(process.env, {
  NODE_ENV: "test",
  JWT_SECRET: randomBytes(32).toString("hex"),
  OTP_SECRET: randomBytes(32).toString("hex"),
  ORIGINS: "http://localhost:5173",
  GOOGLE_CLIENT_ID: "test.apps.googleusercontent.com",
  FROM_EMAIL: "auth@example.com",
  MAIL_PROVIDER: "smtp",
  IP_PER_MINUTE: "100",
  OTP_IP_PER_MINUTE: "10",
});
