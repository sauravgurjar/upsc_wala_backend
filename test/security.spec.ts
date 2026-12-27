import { generateCode } from "../src/modules/auth/otp";
import { normalize, opaque, mac } from "../src/common/security";
test("preserves email aliases", () =>
  expect(normalize(" A.b+x@Gmail.com ")).toBe("a.b+x@gmail.com"));
test("codes, keyed hashes and independent opaque credentials", () => {
  for (let i = 0; i < 50; i++) expect(generateCode()).toMatch(/^\d{6}$/);
  expect(mac("challenge1:012345")).not.toEqual(mac("challenge2:012345"));
  expect(opaque()).toHaveLength(64);
  expect(opaque()).not.toEqual(opaque());
});
