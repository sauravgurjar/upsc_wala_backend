import {
  applyDecorators,
  ArgumentsHost,
  CallHandler,
  CanActivate,
  Catch,
  createParamDecorator,
  ExecutionContext,
  ExceptionFilter,
  HttpCode,
  HttpException,
  Injectable,
  NestInterceptor,
  SetMetadata,
  Type,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import {
  ApiBearerAuth,
  ApiExtraModels,
  ApiOperation,
  ApiProperty,
  ApiResponse,
  getSchemaPath,
} from "@nestjs/swagger";
import type { Request, Response } from "express";
import { map } from "rxjs";
import { Role } from "@prisma/client";
import { Sessions } from "../modules/sessions/sessions";
import { Db } from "../infrastructure/db";
import { Failure } from "./security";
import { env } from "../config/env";
export type Actor = Awaited<ReturnType<Sessions["authenticate"]>>;
type Incoming = Request & { actor: Actor };
export const Current = createParamDecorator(
  (_: unknown, c: ExecutionContext) =>
    c.switchToHttp().getRequest<Incoming>().actor,
);
export const Roles = (...roles: Role[]) => SetMetadata("roles", roles);
export const Public = () => SetMetadata("public", true);
export const LimitOtp = () => SetMetadata("otp", true);
@Injectable()
export class Gate implements CanActivate {
  constructor(
    private db: Db,
    private sessions: Sessions,
    private reflector: Reflector,
  ) {}
  async canActivate(c: ExecutionContext) {
    const req = c.switchToHttp().getRequest<Incoming>();
    const ip = req.ip ?? "unknown";
    const handler = c.getHandler();
    const origin = req.get("origin");
    if (origin && !env.ORIGINS.includes(origin) && req.method !== "GET")
      throw new Failure("CSRF", "Request rejected");
    if (
      req.method === "GET" &&
      ["/api/v1/health", "/api/v1/health/ready"].includes(req.path) &&
      this.reflector.get("public", handler)
    )
      return true;
    if (
      !(await this.db.allow("api", ip, env.IP_PER_MINUTE)) ||
      (this.reflector.get("otp", handler) &&
        !(await this.db.allow("otp", ip, env.OTP_IP_PER_MINUTE)))
    )
      throw new Failure("RATE_LIMITED", "Too many requests");
    if (this.reflector.get("public", handler)) return true;
    const match = /^Bearer ([\w.-]+)$/.exec(req.headers.authorization ?? "");
    if (!match) throw new Failure("UNAUTHORIZED");
    req.actor = await this.sessions.authenticate(match[1]);
    const roles = this.reflector.getAllAndOverride<Role[]>("roles", [
      handler,
      c.getClass(),
    ]);
    return !roles || roles.includes(req.actor.user.role);
  }
}
const statuses: Record<string, number> = {
  RATE_LIMITED: 429,
  CSRF: 403,
  DELIVERY_UNAVAILABLE: 503,
  NOT_READY: 503,
};
@Catch()
export class Errors implements ExceptionFilter {
  catch(e: unknown, h: ArgumentsHost) {
    const res = h.switchToHttp().getResponse<Response>();
    const status =
      e instanceof Failure
        ? (statuses[e.code] ?? 401)
        : e instanceof HttpException
          ? e.getStatus()
          : 500;
    const code = e instanceof Failure ? e.code : "HTTP_" + status;
    const message =
      e instanceof Failure
        ? e.message
        : status >= 500
          ? "Service unavailable"
          : "Request rejected";
    res.status(status).json({
      success: false,
      error: { code, message },
      requestId: res.getHeader("x-request-id"),
    });
  }
}
export class Envelope implements NestInterceptor {
  intercept(_: ExecutionContext, next: CallHandler) {
    return next.handle().pipe(
      map((data: unknown) => ({
        success: true,
        message: "OK",
        data: data ?? null,
      })),
    );
  }
}
class Detail {
  @ApiProperty() code!: string;
  @ApiProperty() message!: string;
}
class ErrorResponse {
  @ApiProperty() success!: boolean;
  @ApiProperty() requestId!: string;
  @ApiProperty() error!: Detail;
}
export function Endpoint(
  summary: string,
  type?: Type,
  options: { public?: boolean; list?: boolean; status?: number } = {},
) {
  const status = options.status ?? 200;
  const ref = { $ref: getSchemaPath(type ?? Detail) };
  return applyDecorators(
    HttpCode(status),
    ApiOperation({ summary }),
    ...(options.public ? [Public()] : [ApiBearerAuth()]),
    ApiExtraModels(type ?? Detail),
    ApiResponse({
      status,
      schema: {
        type: "object",
        required: ["success", "message", "data"],
        properties: {
          success: { type: "boolean", example: true },
          message: { type: "string" },
          data: type
            ? options.list
              ? { type: "array", items: ref }
              : ref
            : { type: "object", nullable: true, example: null },
        },
      },
    }),
    ...[400, 401, 403, 413, 429, 500, 503].map((status) =>
      ApiResponse({ status, type: ErrorResponse }),
    ),
  );
}
