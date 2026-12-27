import { ValidationPipe, INestApplication } from "@nestjs/common";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import { randomUUID } from "node:crypto";
import express, {
  type Request,
  type Response,
  type NextFunction,
} from "express";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import pino from "pino";
import { Envelope, Errors } from "./common/http";
import { env, production } from "./config/env";
import { cookieName } from "./modules/auth/controller";
export const log = pino({
  enabled: env.NODE_ENV !== "test",
  redact: ["headers", "body", "cookies", "authorization", "code", "token"],
});
export function setup(app: INestApplication) {
  app.getHttpAdapter().getInstance().set("trust proxy", env.TRUST_PROXY_HOPS);
  app.setGlobalPrefix("api/v1");
  app.use(helmet());
  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = randomUUID();
    res.set({ "X-Request-Id": requestId, "Cache-Control": "no-store" });
    res.on("finish", () =>
      log.info({ requestId, method: req.method, status: res.statusCode }),
    );
    next();
  });
  app.enableCors({
    origin: env.ORIGINS,
    credentials: true,
    allowedHeaders: ["Authorization", "Content-Type", "X-CSRF"],
    methods: ["GET", "POST", "PATCH", "DELETE"],
  });
  app.use(express.json({ limit: "16kb", inflate: false }), cookieParser());
  app.use(
    (
      err: { status?: number },
      req: Request,
      res: Response,
      next: NextFunction,
    ) => {
      if (!err) return next();
      const status = err.status === 413 ? 413 : 400;
      res.status(status).json({
        success: false,
        error: { code: "HTTP_" + status, message: "Request rejected" },
        requestId: res.getHeader("x-request-id"),
      });
    },
  );
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      disableErrorMessages: true,
    }),
  );
  app.useGlobalFilters(new Errors());
  app.useGlobalInterceptors(new Envelope());
  if (!production) {
    const config = new DocumentBuilder()
      .setTitle("UPSC API")
      .setVersion("1")
      .addBearerAuth()
      .addCookieAuth(cookieName)
      .build();
    SwaggerModule.setup("docs", app, SwaggerModule.createDocument(app, config));
  }
  return app;
}
