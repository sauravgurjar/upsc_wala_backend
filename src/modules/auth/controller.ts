import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  Res,
} from "@nestjs/common";
import { ApiCookieAuth, ApiHeader, ApiTags } from "@nestjs/swagger";
import type { Request, Response } from "express";
import { env, production } from "../../config/env";
import { Current, Endpoint, LimitOtp, type Actor } from "../../common/http";
import { Failure } from "../../common/security";
import { Sessions } from "../sessions/sessions";
import { Auth } from "./auth";
import { OtpService } from "./otp";
import {
  Credentials,
  Device,
  Email,
  GoogleToken,
  Link,
  Profile,
  Verify,
} from "./dto";
export const cookieName = production ? "__Host-refresh" : "refresh";
const cookie = {
  httpOnly: true,
  secure: production,
  sameSite: production ? ("none" as const) : ("strict" as const),
  path: "/",
};
const device = (req: Request) =>
  /mobile|android/i.test(req.get("user-agent") ?? "")
    ? "Mobile"
    : "Desktop or other";
function respond(
  res: Response,
  result: Awaited<ReturnType<Sessions["rotate"]>>,
) {
  res.cookie(cookieName, result.refresh, {
    ...cookie,
    expires: result.expiresAt,
  });
  return result.data;
}
const Reply = () => Res({ passthrough: true });
@ApiTags("Authentication")
@Controller("auth")
export class AuthController {
  constructor(
    private auth: Auth,
    private sessions: Sessions,
    private otp: OtpService,
  ) {}
  @Post("email/send-otp")
  @LimitOtp()
  @Endpoint("Request an email code", undefined, { public: true, status: 202 })
  send(@Body() body: Email) {
    return this.otp.send(body.email);
  }
  @Post("email/resend-otp")
  @LimitOtp()
  @Endpoint("Replace the code subject to the same limits", undefined, {
    public: true,
    status: 202,
  })
  resend(@Body() body: Email) {
    return this.otp.send(body.email);
  }
  @Post("email/verify-otp")
  @Endpoint("Exchange a code for credentials", Credentials, { public: true })
  async email(@Body() b: Verify, @Req() req: Request, @Reply() res: Response) {
    return respond(res, await this.auth.email(b.email, b.code, device(req)));
  }
  @Post("google")
  @Endpoint("Sign in with a Google ID token", Credentials, { public: true })
  async google(
    @Body() b: GoogleToken,
    @Req() req: Request,
    @Reply() res: Response,
  ) {
    return respond(res, await this.auth.signInGoogle(b.idToken, device(req)));
  }
  @Post("link")
  @Endpoint(
    "Connect an existing account using Google and matching email code",
    Credentials,
    { public: true },
  )
  async link(@Body() b: Link, @Req() req: Request, @Reply() res: Response) {
    return respond(
      res,
      await this.auth.signInGoogle(b.idToken, device(req), b.code),
    );
  }
  @Post("refresh")
  @ApiCookieAuth()
  @ApiHeader({ name: "X-CSRF", required: true, example: "1" })
  @ApiHeader({ name: "Origin", required: true })
  @Endpoint("Rotate refresh cookie", Credentials, { public: true })
  async refresh(@Req() req: Request, @Reply() res: Response) {
    if (
      !env.ORIGINS.includes(req.get("origin") ?? "") ||
      req.get("x-csrf") !== "1"
    )
      throw new Failure("CSRF", "Request rejected");
    return respond(res, await this.sessions.rotate(req.cookies[cookieName]));
  }
  @Get("me")
  @Endpoint("Read current profile", Profile)
  me(@Current() actor: Actor) {
    return actor.user;
  }
  @Get("sessions")
  @Endpoint("List active devices", Device, { list: true })
  list(@Current() actor: Actor) {
    return this.sessions.list(actor);
  }
  @Delete("sessions/:id")
  @Endpoint("Revoke an owned session")
  revoke(@Current() actor: Actor, @Param("id", ParseUUIDPipe) id: string) {
    return this.sessions.revoke(actor.sub, id);
  }
  @Post("logout")
  @Endpoint("End the current session")
  async logout(@Current() actor: Actor, @Reply() res: Response) {
    await this.sessions.revoke(actor.sub, actor.sid);
    res.clearCookie(cookieName, cookie);
  }
  @Post("logout-all")
  @Endpoint("End all sessions")
  async logoutAll(@Current() actor: Actor, @Reply() res: Response) {
    await this.sessions.revoke(actor.sub);
    res.clearCookie(cookieName, cookie);
  }
}
