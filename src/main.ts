import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { setup, log } from "./setup";
import { env } from "./config/env";
import { Db } from "./infrastructure/db";
async function main() {
  const app = setup(
    await NestFactory.create(AppModule, {
      bodyParser: false,
      logger: false,
      abortOnError: false,
    }),
  );
  app.enableShutdownHooks();
  const db = app.get(Db);
  const clean = () => db.cleanup().catch(() => log.warn("Cleanup failed"));
  setInterval(clean, 3600000).unref();
  await app.listen(env.PORT, "0.0.0.0");
  void clean();
  log.info("API listening");
}
void main().catch((error: unknown) => {
  if (
    error instanceof Error &&
    "code" in error &&
    error.code === "EADDRINUSE"
  ) {
    log.fatal(
      { port: env.PORT },
      "Port already in use. If running Compose, run docker compose stop api before pnpm dev.",
    );
  } else {
    log.fatal("Startup failed");
  }
  process.exit(1);
});
