FROM node:26-bookworm-slim AS base
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
FROM base AS build
RUN npm install --global pnpm@10.34.10
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY prisma prisma
COPY prisma.config.ts tsconfig*.json ./
RUN pnpm generate
COPY src src
RUN pnpm build
FROM build AS migrate
USER node
CMD ["pnpm","migrate"]
FROM build AS dependencies
RUN CI=true pnpm prune --prod && node -e "require('@prisma/client').PrismaClient"
FROM base AS runtime
ENV NODE_ENV=production
COPY --from=dependencies /app/node_modules node_modules
COPY --from=build /app/dist dist
COPY package.json ./
USER node
EXPOSE 3000
CMD ["node","dist/main.js"]
