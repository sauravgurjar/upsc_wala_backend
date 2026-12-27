import "reflect-metadata";
import { Test } from "@nestjs/testing";
import type { INestApplication } from "@nestjs/common";
import request from "supertest";
import { randomUUID } from "node:crypto";
import { AppModule } from "../src/app.module";
import { Db } from "../src/infrastructure/db";
import { GoogleProvider, MailProvider } from "../src/infrastructure/providers";
import { setup } from "../src/setup";
import { env } from "../src/config/env";
import { after } from "../src/common/security";
let app: INestApplication, db: Db, email: string, code: string;
const send = jest.fn(async (_: string, c: string) => {
  code = c;
});
const verify = jest.fn(async (token: string) => {
  if (token === "bad") throw Error();
  return { provider: "GOOGLE", subject: token, email, name: "Sample" };
});
const api = () => request(app.getHttpServer());
const base = "/api/v1/auth/";
const post = (path: string) => api().post(base + path);
const get = (token: string, path = "me") =>
  api()
    .get(base + path)
    .auth(token, { type: "bearer" });
const issue = (path = "send") =>
  post("email/" + path + "-otp")
    .send({ email })
    .expect(202);
const confirm = (value = code) =>
  post("email/verify-otp").send({ email, code: value });
const google = (idToken = email) => post("google").send({ idToken });
const cookie = (response: request.Response) =>
  response.headers["set-cookie"][0].split(";")[0];
const refresh = (value: string) =>
  post("refresh")
    .set("Cookie", value)
    .set("Origin", env.ORIGINS[0])
    .set("X-CSRF", "1");
beforeAll(async () => {
  if (
    env.NODE_ENV !== "test" ||
    !new URL(env.DATABASE_URL).pathname.endsWith("_test")
  )
    throw Error("Use an isolated *_test database");
  const mod = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(MailProvider)
    .useValue({ send })
    .overrideProvider(GoogleProvider)
    .useValue({ verify })
    .compile();
  app = setup(mod.createNestApplication({ bodyParser: false, logger: false }));
  await app.init();
  db = app.get(Db);
});
beforeEach(async () => {
  await db.rateLimit.deleteMany();
  email = randomUUID() + "@example.com";
  send.mockClear();
});
afterAll(async () => {
  await app?.close();
});
test("protected routes, status, Swagger, validation and size", async () => {
  await api()
    .get(base + "me")
    .expect(401);
  await api().get("/api/v1/health/ready").expect(200);
  const doc = await api().get("/docs-json").expect(200);
  expect(Object.keys(doc.body.paths)).toHaveLength(14);
  await post("email/send-otp").send({ email: "invalid" }).expect(400);
  await post("google")
    .send({ idToken: "a".repeat(17000) })
    .expect(413);
});
test("cooldown, single atomic registration, replay, profile", async () => {
  await Promise.all([issue(), issue("resend")]);
  expect(send).toHaveBeenCalledTimes(1);
  expect(await db.user.count({ where: { email } })).toBe(0);
  const pair = await Promise.all([confirm(), confirm()]);
  expect(pair.map((r) => r.status).sort()).toEqual([200, 401]);
  await confirm().expect(401);
  const token = pair.find((r) => r.status === 200)?.body.data.accessToken;
  await get(token).expect(200);
  await api()
    .patch("/api/v1/users/me")
    .auth(token, { type: "bearer" })
    .send({ name: "A", role: "ADMIN" })
    .expect(400);
  await api()
    .patch("/api/v1/users/me")
    .auth(token, { type: "bearer" })
    .send({ name: "A" })
    .expect(200);
  expect(await db.user.count({ where: { email } })).toBe(1);
});
test("wrong attempts commit and fifth blocks correct code", async () => {
  await issue();
  for (let i = 0; i < 5; i++)
    await confirm(code === "000000" ? "111111" : "000000").expect(401);
  await confirm().expect(401);
  expect(
    (
      await db.otpChallenge.findFirstOrThrow({
        where: { normalizedEmail: email },
      })
    ).attempts,
  ).toBe(5);
});
test("expiration and hourly cap across replacement requests", async () => {
  await issue();
  const where = { normalizedEmail: email };
  await db.otpChallenge.updateMany({ where, data: { expiresAt: after(-1) } });
  await confirm().expect(401);
  for (let i = 0; i < 5; i++) {
    await db.otpChallenge.updateMany({
      where,
      data: { createdAt: after(-65) },
    });
    await issue("resend");
  }
  expect(send).toHaveBeenCalledTimes(5);
  expect(
    await db.otpChallenge.count({ where: { ...where, invalidatedAt: null } }),
  ).toBe(1);
});
test("IP budget", async () => {
  for (let i = 0; i < env.OTP_IP_PER_MINUTE; i++) await issue();
  await post("email/resend-otp").send({ email }).expect(429);
});
test("Google registration race, matching email cannot link implicitly, dual proof", async () => {
  await google("bad").expect(401);
  const pair = await Promise.all([google().expect(200), google().expect(200)]);
  expect(pair[0].body.data.user.id).toEqual(pair[1].body.data.user.id);
  await google(randomUUID()).expect(401);
  await issue();
  await confirm().expect(401);
  await db.otpChallenge.updateMany({
    where: { normalizedEmail: email },
    data: { createdAt: after(-61) },
  });
  await issue();
  await post("link").send({ idToken: email, code }).expect(200);
  expect(await db.authIdentity.count({ where: { user: { email } } })).toBe(2);
});
test("cookie, CSRF, rotation and family replay", async () => {
  const a = await google().expect(200);
  expect(a.headers["set-cookie"][0]).toMatch(/HttpOnly/);
  await post("refresh").set("Cookie", cookie(a)).expect(403);
  await refresh(cookie(a))
    .set("Origin", "https://untrusted.example")
    .expect(403);
  const b = await refresh(cookie(a)).expect(200);
  expect(cookie(a)).not.toBe(cookie(b));
  await refresh(cookie(a)).expect(401);
  await refresh(cookie(b)).expect(401);
  await get(b.body.data.accessToken).expect(401);
});
test("ownership, logout and all devices", async () => {
  const a = (await google()).body.data.accessToken;
  const b = (await google()).body.data.accessToken;
  const id = (await get(a, "sessions")).body.data[0].id;
  email = randomUUID() + "@example.com";
  const other = (await google()).body.data.accessToken;
  await api()
    .delete(base + "sessions/" + id)
    .auth(other, { type: "bearer" })
    .expect(200);
  expect((await get(a, "sessions")).body.data).toHaveLength(2);
  await post("logout").auth(a, { type: "bearer" }).expect(200);
  await get(a).expect(401);
  await get(b).expect(200);
  const c = (await google(email)).body.data.accessToken;
  await post("logout-all").auth(other, { type: "bearer" }).expect(200);
  await get(c).expect(401);
  await get(b).expect(200);
});
test("disabled accounts lose access immediately", async () => {
  const a = await google().expect(200);
  await db.user.update({
    where: { normalizedEmail: email },
    data: { status: "DISABLED" },
  });
  await get(a.body.data.accessToken).expect(401);
  await refresh(cookie(a)).expect(401);
  await google().expect(401);
});
test("concurrent refresh grants one rotation then contains replay", async () => {
  const original = cookie(await google().expect(200));
  const pair = await Promise.all([refresh(original), refresh(original)]);
  expect(pair.map((r) => r.status).sort()).toEqual([200, 401]);
  const winner = pair.find((r) => r.status === 200)!;
  await refresh(cookie(winner)).expect(401);
});
test("existing email user signs in again and can link Google explicitly", async () => {
  await issue();
  const first = await confirm().expect(200);
  await google().expect(401);
  const again = async () => {
    await db.otpChallenge.updateMany({
      where: { normalizedEmail: email },
      data: { createdAt: after(-61) },
    });
    await issue();
  };
  await again();
  const second = await confirm().expect(200);
  expect(second.body.data.user.id).toBe(first.body.data.user.id);
  await again();
  await post("link").send({ idToken: email, code }).expect(200);
  const linked = await google().expect(200);
  expect(linked.body.data.user.id).toBe(first.body.data.user.id);
  const sid = (await get(linked.body.data.accessToken, "sessions")).body.data[0]
    .id;
  await api()
    .delete(base + "sessions/" + sid)
    .auth(first.body.data.accessToken, { type: "bearer" })
    .expect(200);
  expect(
    (await get(first.body.data.accessToken, "sessions")).body.data,
  ).toHaveLength(3);
});
test("a conflicting Google subject cannot partially attach an email identity", async () => {
  const original = await google().expect(200);
  await issue();
  await post("link").send({ idToken: randomUUID(), code }).expect(401);
  const identities = await db.authIdentity.findMany({
    where: { userId: original.body.data.user.id },
  });
  expect(identities.map((i) => i.provider)).toEqual(["GOOGLE"]);
  await confirm().expect(401);
});
