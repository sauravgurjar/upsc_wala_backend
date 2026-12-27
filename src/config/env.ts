import "dotenv/config";
import { z } from "zod";
const positive = z.coerce.number().int().positive();
const secret = z.string().regex(/^[a-f0-9]{64}$/);
const databaseUrl = z.url({ protocol: /^postgres(ql)?$/ }).transform((value) => {
  const url = new URL(value);
  if (
    url.hostname.endsWith(".neon.tech") &&
    url.searchParams.get("sslmode") === "require"
  ) {
    url.searchParams.set("sslmode", "verify-full");
    return url.toString();
  }
  return value;
});
const schema = z
  .object({
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),
    PORT: positive.max(65535).default(3000),
    DATABASE_URL: databaseUrl,
    POOL_SIZE: positive.default(5),
    ORIGINS: z
      .string()
      .transform((s) => s.split(","))
      .pipe(
        z.array(
          z.url().refine((s) => new URL(s).origin === s && /^https?:/.test(s)),
        ),
      ),
    TRUST_PROXY_HOPS: z.coerce.number().int().nonnegative().default(0),
    JWT_SECRET: secret,
    OTP_SECRET: secret,
    JWT_ISSUER: z.string().min(1).default("upsc-api"),
    JWT_AUDIENCE: z.string().min(1).default("upsc-web"),
    ACCESS_SECONDS: positive.max(3600).default(900),
    REFRESH_SECONDS: positive.max(7776000).default(2592000),
    IP_PER_MINUTE: positive.default(100),
    OTP_IP_PER_MINUTE: positive.default(10),
    GOOGLE_CLIENT_ID: z.string().endsWith(".apps.googleusercontent.com"),
    MAIL_PROVIDER: z.enum(["smtp", "resend"]),
    SMTP_HOST: z.string().default("localhost"),
    FROM_EMAIL: z.email(),
    RESEND_API_KEY: z.string().optional(),
  })
  .refine(
    (e) =>
      e.JWT_SECRET !== e.OTP_SECRET &&
      (e.MAIL_PROVIDER !== "resend" || !!e.RESEND_API_KEY) &&
      (e.NODE_ENV !== "production" ||
        (e.ORIGINS.every((o) => o.startsWith("https://")) &&
          e.MAIL_PROVIDER === "resend" &&
          !e.GOOGLE_CLIENT_ID.startsWith("replace.") &&
          new URL(e.DATABASE_URL).searchParams.get("sslmode") ===
            "verify-full")),
  );
const parsed = schema.safeParse(process.env);
if (!parsed.success)
  throw Error(
    "Invalid configuration: " +
      parsed.error.issues
        .map((i) => i.path.join(".") || "security constraints")
        .join(","),
  );
export const env = parsed.data;
export const production = env.NODE_ENV === "production";
