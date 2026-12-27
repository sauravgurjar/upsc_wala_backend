# UPSC passwordless API

Node 26 LTS, NestJS, strict TypeScript and Prisma 7.10 on PostgreSQL. One HTTP service handles authentication, profiles and device sessions. No queue, distributed cache or separate worker is required.

## Local setup

Use Node 26, pnpm 10.34.10, Docker Compose and OpenSSL. The development ports are 3100 for HTTP, 55432 for PostgreSQL, 1025 for SMTP and 8025 for Mailpit. Compose binds them to loopback. Use the same hostname throughout browser testing.

```bash
nvm install
npm install -g pnpm@10.34.10
pnpm install --frozen-lockfile
# Create once. Keep .env private.
umask 077
test -f .env || sed -e "s/^JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" \
  -e "s/^OTP_SECRET=.*/OTP_SECRET=$(openssl rand -hex 32)/" .env.example > .env
docker compose stop api # free port 3100 when switching from the full Compose stack
docker compose up -d --wait db mailpit
pnpm generate
pnpm migrate
pnpm dev
```

Alternatively, after creating .env, run `docker compose up --build` for the entire stack. The migration container exits after deploying the schema. The API container uses local SMTP. Keep these credentials and the development Compose file local. Use `docker compose down` to stop the stack and retain the database volume.

Open [Mailpit](http://localhost:8025) for local codes and [Swagger](http://localhost:3100/docs) for interactive contracts. [OpenAPI JSON](openapi.json) is a development snapshot of all 14 operations. Regenerate it with `curl -fsS localhost:3100/docs-json | pnpm exec prettier --parser json > openapi.json`. Production disables the docs. The Google placeholder lets email sign-in start locally. Replace it before testing Google.

## Checks

Use an isolated, disposable database whose name ends with `_test`. The integration suite clears its rate limits and inserts synthetic data. Never use real credentials in tests. The Jest setup generates independent keys and overrides provider settings. CI starts an empty PostgreSQL 18 service.

```bash
docker compose exec db createdb -U app auth_test # once
(
  export DATABASE_URL=postgresql://app:local@localhost:55432/auth_test
  export DIRECT_URL="$DATABASE_URL"
  pnpm migrate && pnpm test
)
pnpm lint && pnpm typecheck && pnpm build
pnpm exec prettier --check src test
pnpm start
```

After schema edits, use `pnpm exec prisma migrate dev --name change_name` on a development database, inspect and commit the SQL, and regenerate the client. Deploy committed migrations once before rolling out an API release.

## Architecture and files

```text
.github/workflows/ci.yml
.dockerignore  .env.example  .gitignore  .nvmrc
Dockerfile  compose.yaml  README.md  openapi.json
package.json  pnpm-lock.yaml  eslint.config.mjs
tsconfig.json  tsconfig.build.json  prisma.config.ts
prisma/
  schema.prisma
  migrations/
    migration_lock.toml
    001_init/migration.sql
src/
  main.ts  setup.ts  app.module.ts
  config/env.ts
  common/http.ts  common/security.ts
  infrastructure/db.ts  infrastructure/providers.ts
  modules/
    auth/auth.ts  auth/controller.ts  auth/dto.ts  auth/otp.ts
    users/accounts.ts  users/users.module.ts
    sessions/repository.ts  sessions/sessions.ts
    health/controller.ts
test/
  env.ts  api.spec.ts  google.spec.ts  security.spec.ts
```

Controllers translate validated DTOs and set cookies. A global guard authenticates by default. Explicit public handlers cover initial proofs, refresh and health. Apply `@Roles("ADMIN")` to restrict a protected route. Authorization reads current database state on each request. A filter returns sanitized errors and the interceptor wraps successful results. Pino records only request ID, method and status for HTTP traffic.

Auth coordinates OTP or Google proof, account resolution and session creation. Replace GoogleProvider or MailProvider via Nest bindings. Accounts owns identity queries. OTP and session repositories isolate transactional storage. PostgreSQL transaction-scoped advisory locks serialize proof consumption, registration and rotation across replicas. Unique keys enforce one user per normalized address, one identity per provider per user and one owner per provider subject. Normalization trims and lowercases while preserving dots and plus tags. All provider calls run outside database transactions.

### Authentication

```mermaid
sequenceDiagram
  participant UI
  participant API
  participant PG as PostgreSQL
  participant Mail as Resend or Mailpit
  UI->>API: POST email/send-otp or resend-otp
  API->>PG: Lock email, enforce rolling limits, replace challenge
  opt Issued
    API->>Mail: Deliver six digits
  end
  API-->>UI: 202 for accepted or suppressed send
  UI->>API: POST email/verify-otp
  API->>PG: Lock, compare HMAC and commit attempts or consumption
  alt Valid and identity allowed
    API->>PG: Resolve user and open session in same transaction
    API-->>UI: Access JWT and HttpOnly cookie
  else Invalid or conflicting
    API-->>UI: 401
  end
```

```mermaid
sequenceDiagram
  participant UI
  participant Google
  participant API
  participant DB
  UI->>Google: Google Identity Services sign-in
  Google-->>UI: ID token
  UI->>API: POST auth/google
  API->>API: Verify signature, issuer, audience, expiry and email
  API->>DB: Look up stable subject
  alt Existing subject or new address
    API-->>UI: Credentials
  else Address already owned
    API-->>UI: Identity unavailable
    UI->>API: Request email code and explicitly confirm linking
    UI->>API: POST auth/link with ID token and code
    API->>DB: Verify both, attach missing identity, open session
    API-->>UI: Credentials
  end
```

```mermaid
sequenceDiagram
  participant UI
  participant API
  participant DB
  UI->>API: POST refresh with cookie, Origin and X-CSRF
  API->>DB: Serialize by SHA-256 hash
  alt Active unused token
    API->>DB: Store successor hash and mark parent used
    API-->>UI: New JWT and cookie
  else Used token
    API->>DB: Revoke session family and audit
    API-->>UI: 401 after commit
  end
```

### Data model

```mermaid
erDiagram
  User ||--o{ AuthIdentity : owns
  User ||--o{ Session : opens
  Session ||--o{ RefreshToken : contains
  RefreshToken o|--o| RefreshToken : replaces
  User o|--o{ AuditLog : generates
  User {
    uuid id PK
    string normalizedEmail UK
    Role role
    Status status
  }
  AuthIdentity {
    uuid id PK
    uuid userId FK
    Provider provider
    string providerUserId
  }
  Session {
    uuid id PK
    uuid userId FK
    datetime expiresAt
  }
  RefreshToken {
    uuid id PK
    uuid sessionId FK
    string tokenHash UK
    uuid replacedById FK
  }
  AuditLog {
    uuid id PK
    uuid userId FK
    string action
  }
  OtpChallenge {
    uuid id PK
    string normalizedEmail
    string codeHash
    int attempts
  }
  RateLimit {
    string key PK
    int hits
    datetime expiresAt
  }
```

Challenges exist before registration. Expired codes cannot authenticate after five minutes. Challenge rows remain for one hour to enforce the rolling request budget. Each replacement invalidates earlier codes. The same limit of five sends per hour and 60 seconds between sends applies to both paths. Each code permits five wrong guesses. Failed sends invalidate the challenge and count toward the budget. PostgreSQL stores HMAC-keyed IP counters in one-minute windows. Defaults are 100 requests and 10 code requests per IP per window. Liveness and readiness probes bypass these counters.

Sessions record a coarse device class and update last activity on rotation. A 30-day absolute lifetime bounds the entire family. Startup and hourly cleanup remove expired sessions and counters, old challenges and audit entries older than 90 days. Deleting a user cascades to identities and sessions, deleting a session cascades to tokens, and audit references become null.

## Client integration

List the exact frontend origins, separated by commas without paths, in ORIGINS. Production origins must use HTTPS. For a Vercel frontend at `https://upsc-wala-frontend.vercel.app` and Render API at `https://upsc-wala-backend.onrender.com`, set the Render service's ORIGINS to `https://upsc-wala-frontend.vercel.app`. Use `credentials: "include"` on sign-in, linking and refresh. Keep data.accessToken in memory. Send `Authorization: Bearer <token>` on protected requests. Store neither token in browser storage. GET auth/me restores the current profile after a successful refresh.

On page reload or before the 900-second access lifetime ends, POST auth/refresh with a custom `X-CSRF: 1` header and `credentials: "include"`. The browser supplies Origin. Refresh requires an exact allowed Origin, the header and the HttpOnly refresh cookie. Production uses a Secure host-only cookie named __Host-refresh with SameSite=None so the Vercel frontend can send it to the Render API; development keeps SameSite=Strict. Browsers that block third-party cookies may still block refresh across these domains. A custom API domain under the frontend's site avoids that limit. This is the only endpoint authenticating by cookie. Serialize refresh across tabs with Web Locks or a shared worker. Duplicate submissions, including blind retries after a lost response, revoke the family. On failure clear memory and prompt for sign-in. Logout requires a bearer token, so refresh first if necessary. Clear UI state on logout. Never render names as HTML.

### Try the API

Use a private terminal. The temporary cookie jar contains a credential. These examples require jq. Read the code in Mailpit. Avoid shell tracing and shared command histories.

```bash
api=http://localhost:3100/api/v1
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
curl -sS "$api/health/ready"
curl -sS "$api/auth/email/send-otp" --json '{"email":"reader@example.com"}'
read -rs -p "Code " code
access=$(printf '{"email":"reader@example.com","code":"%s"}' "$code" |
  curl -sS -c "$jar" "$api/auth/email/verify-otp" --json @- | jq -er .data.accessToken)
curl -sS "$api/auth/me" -H "Authorization: Bearer $access"
curl -sS "$api/users/me" -X PATCH -H "Authorization: Bearer $access" --json '{"name":"Sam"}'
access=$(curl -sS -X POST "$api/auth/refresh" -b "$jar" -c "$jar" \
  -H 'Origin: http://localhost:5173' -H 'X-CSRF: 1' | jq -er .data.accessToken)
curl -sS "$api/auth/sessions" -H "Authorization: Bearer $access"
curl -sS "$api/auth/logout" -X POST -H "Authorization: Bearer $access" -b "$jar" -c "$jar"
unset access code
```

### Google

1. Configure the consent screen and test users in Google Cloud. Create a Web application OAuth client and register each [authorized JavaScript origin](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid), including http://localhost:5173 for development. Use separate production and development clients.
2. Set GOOGLE_CLIENT_ID on both sides. Use Google Identity Services' JavaScript callback flow without a nonce. The API rejects nonce-bearing tokens because this flow has no server-issued nonce. No OAuth client secret or redirect handler is used.
3. Send the callback credential as JSON `{"idToken":"..."}` to POST auth/google. The official library [verifies the ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). A Google subject remains the identity key even if its email changes. Google verification for a third-party address may predate its current mailbox owner. A verified Google claim alone never binds an existing email account.
4. For IDENTITY_UNAVAILABLE offer the original sign-in method or explicit linking. After consent, request a **new** OTP for the matching Google address, then POST auth/link with `{"idToken":"...","code":"123456"}`. The server derives the address from Google. Both proofs must be valid, and an existing account must own that address. A different linked Google subject cannot be replaced. No accounts are merged. Linking returns a new session.

### Neon

This repository keeps its NestJS API and Prisma `pg` adapter. To connect the API to the linked Neon project, run `neon init` and `neon deploy` from the project root. The CLI pulls `DATABASE_URL` (pooled, for the API) and `DATABASE_URL_UNPOOLED` (direct, for Prisma migrations) into `.env`. Run `pnpm migrate` before starting the API. `prisma.config.ts` selects the direct URL for migrations, while the API reads the pooled `DATABASE_URL`. Keep `.env` private. `neon.ts` declares Postgres as the utilized service; the app's existing Google and email sign-in remain in NestJS.

Create a project near the API region. Create separate runtime and migration roles. Set DATABASE_URL to the [pooled connection](https://neon.com/docs/connect/connection-pooling) with the pooler hostname and DIRECT_URL to the direct migration connection only in release jobs. Require `sslmode=verify-full` in the runtime URL. URL-encode credentials. Use a dedicated database and grant runtime schema usage and SELECT, INSERT, UPDATE and DELETE on application tables. Keep DDL rights with the migration role. Start with POOL_SIZE=5 per replica and review aggregate connection usage when scaling. The adapter uses pg over TLS. Transaction-scoped locks work with transaction pooling.

### Resend

Verify a dedicated sending subdomain in [Resend](https://resend.com/docs/dashboard/domains/introduction), add the supplied SPF and DKIM records, then configure DMARC. Issue a domain-scoped sending key. Set MAIL_PROVIDER=resend, FROM_EMAIL to an address on that domain and RESEND_API_KEY via the secret manager. Verify delivery with a controlled inbox. Monitor rejected sends, bounces and quotas. A delivery failure returns 503 and the cooldown remains active. Mailpit is development only.

## Deploy on Render

1. Push the repository to a private remote. Run CI, back up the target and run `pnpm install --frozen-lockfile && pnpm migrate` with the direct migration URL in a trusted release environment. Do not expose that credential to the web service.
2. Create a [Docker web service](https://render.com/docs/docker) from this Dockerfile. Use the final non-root stage. Supply the variables from .env.example in the service dashboard. Set NODE_ENV=production, production client ID, Resend, verified TLS database URL, HTTPS origins and distinct random JWT_SECRET and OTP_SECRET values from two separate `openssl rand -hex 32` calls. Use unique issuer and audience per environment. Accept the host's PORT. Set TRUST_PROXY_HOPS only after verifying the ingress topology and forwarded header handling.
3. Attach a custom API domain under the frontend site, enforce HTTPS and configure /api/v1/health as the liveness probe. Check /api/v1/health/ready after releases. Frequent database probes keep serverless compute awake. Verify login, refresh, logout and origin rejection before routing traffic. Roll back to a compatible image if checks fail. Prefer backward-compatible migrations and defer destructive changes until older replicas are gone.

### Cost and limits

Provider pages checked December 27, 2026. A small prototype within all three free allowances can have zero base service charges. Domain registration, overages and paid plans are separate. Recheck the linked limits before launch.

| Provider | Free allowance and upgrade signal |
| --- | --- |
| [Neon](https://neon.com/pricing) | 100 CU-hours per project monthly. Review storage, backup retention and compute before running continuously. |
| [Resend](https://resend.com/docs/knowledge-base/account-quotas-and-limits) | 100 emails per day and 3,000 per month. Include resends and abuse in forecasts. Upgrade before either limit can block sign-in. |
| [Render](https://render.com/docs/free) | 750 free instance hours per workspace monthly. Idle web services spin down after 15 minutes. Choose an always-on paid instance for production availability. |

### Release security checklist

- [ ] Restrict database and secret access, enable backups and test restores. Rotate keys on exposure. Revoke all sessions after a suspected refresh leak.
- [ ] Check proxy trust with spoofed forwarding headers, enforce edge request limits and restrict probes. Add upstream abuse controls for distributed attacks.
- [ ] Verify allowed origins and [custom-header CSRF protection](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), HTTPS, cookie flags and frontend XSS defenses.
- [ ] Review ADMIN grants through an audited operator process. Disable compromised accounts and revoke their sessions before reactivation.
- [ ] Exclude credentials, request bodies, headers and query strings from proxy logs and tracing. Monitor 401, 429, 5xx, REFRESH_REUSE and DELIVERY_FAILURE events. Review retention against local privacy requirements.
- [ ] Check dependency advisories, rebuild images regularly, run CI and test real Google and Resend credentials in staging.
