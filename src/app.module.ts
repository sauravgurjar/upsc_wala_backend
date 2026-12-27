import { SessionRepository } from "./modules/sessions/repository";
import { Module } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import { JwtModule } from "@nestjs/jwt";
import { Gate } from "./common/http";
import { env } from "./config/env";
import { DatabaseModule } from "./infrastructure/db";
import {
  Google,
  GoogleProvider,
  MailProvider,
  LocalMail,
  ResendMail,
} from "./infrastructure/providers";
import { Auth } from "./modules/auth/auth";
import { OtpRepository, OtpService } from "./modules/auth/otp";
import { AuthController } from "./modules/auth/controller";
import { HealthController } from "./modules/health/controller";
import { Sessions } from "./modules/sessions/sessions";
import { UsersModule } from "./modules/users/users.module";
@Module({
  imports: [JwtModule.register({})],
  providers: [Sessions, SessionRepository],
  exports: [Sessions],
})
class SessionsModule {}
@Module({
  imports: [UsersModule, SessionsModule],
  controllers: [AuthController],
  providers: [
    Auth,
    OtpRepository,
    OtpService,
    { provide: GoogleProvider, useClass: Google },
    {
      provide: MailProvider,
      useClass: env.MAIL_PROVIDER === "smtp" ? LocalMail : ResendMail,
    },
    { provide: APP_GUARD, useClass: Gate },
  ],
})
class AuthModule {}
@Module({
  imports: [DatabaseModule, AuthModule],
  controllers: [HealthController],
})
export class AppModule {}
