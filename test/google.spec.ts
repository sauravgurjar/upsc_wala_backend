import { OAuth2Client, LoginTicket, TokenPayload } from "google-auth-library";
import { Google } from "../src/infrastructure/providers";
import { env } from "../src/config/env";
const valid: TokenPayload = {
  iss: "https://accounts.google.com",
  aud: env.GOOGLE_CLIENT_ID,
  exp: Math.floor(Date.now() / 1000) + 120,
  iat: Math.floor(Date.now() / 1000),
  sub: "123",
  email: "user@example.org",
  email_verified: true,
};
afterEach(() => {
  jest.restoreAllMocks();
});
function mock(payload: TokenPayload) {
  return jest
    .spyOn(OAuth2Client.prototype, "verifyIdToken")
    .mockImplementation(async () => new LoginTicket("jwt", payload));
}
test("passes expected audience to official verifier and uses sub", async () => {
  const verify = mock(valid);
  expect((await new Google().verify("signed")).subject).toBe(valid.sub);
  expect(verify).toHaveBeenCalledWith({
    idToken: "signed",
    audience: env.GOOGLE_CLIENT_ID,
  });
});
test.each([
  { iss: "invalid" },
  { aud: "other" },
  { exp: 1 },
  { email_verified: false },
  { nonce: "unexpected" },
  { sub: "" },
])("rejects invalid claims %j", async (override) => {
  mock({ ...valid, ...override });
  await expect(new Google().verify("invalid")).rejects.toMatchObject({
    code: "INVALID_GOOGLE_TOKEN",
  });
});
