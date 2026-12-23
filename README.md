# djong-saas-kit

Zero-dependency full-stack multi-tenant SaaS starter template built on Node.js 22+ native APIs (`node:http`, `node:sqlite`, `node:crypto`, `node:test`).

Clone or click **Use this template** on GitHub and start the server immediately with `node src/server.js` — no `npm install`, no build step, and zero runtime dependencies (`"dependencies": {}`).

Indonesian documentation: [README.id.md](./README.id.md)

## Features

- **Native SQLite Persistence (`src/db.js`)**: Uses `node:sqlite` (`DatabaseSync`) with WAL mode, foreign keys, and schema for `users`, `workspaces`, `memberships`, `api_keys`, `subscriptions`, `webhook_events`, and `audit_logs`.
- **Authentication & RBAC (`src/auth.js`)**:
  - `scrypt` password hashing with per-user random salt and constant-time comparison
  - HMAC-SHA256 JWT tokens with `jti` revocation set (`/api/auth/logout`)
  - RFC 6238 TOTP 2FA setup and verification
  - Brute-force login lockout (5 failed attempts -> 15 minute lock)
  - Workspace RBAC hierarchy (`owner` > `admin` > `member`)
  - Hashed API keys (`dk_live_...`, SHA-256 stored digest)
- **Billing Webhooks & Plan Quotas (`src/billing.js`)**:
  - Constant-time HMAC-SHA256 webhook signature verification (`stripe-signature` timestamped `t=...,v1=...` or `sha256=...`)
  - Replay/idempotency protection backed by `webhook_events` (`409 Conflict` on duplicate event IDs)
  - Payload normalizer for Stripe, Midtrans, Xendit, and generic webhook payloads
  - Plan quotas (`free`, `pro`, `enterprise`) enforced on workspace members and API keys
- **Built-in MCP Server (`src/mcp.js`)**:
  - `POST /__djong/mcp` JSON-RPC 2.0 endpoint exposing `workspace_stats`, `audit_log_query`, and `plan_check`
- **Zero-Dependency Dashboard UI (`src/ui.js`)**:
  - Responsive light/dark theme UI with Auth modal, Workspace switcher, API Key manager, Billing quota summary, and live Audit Log table via SSE (`/__djong/live`)
  - Strict Content-Security-Policy with separate `/__djong/ui.css` and `/__djong/ui.js` assets (no inline styles or inline scripts)
- **Security Headers (`src/server.js`)**: CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.

## Quick Start

Requirements: Node.js 22.0.0 or newer.

```bash
git clone https://github.com/sahabatservice/djong-saas-kit.git
cd djong-saas-kit
node src/server.js
```

Open `http://127.0.0.1:3000` in your browser.

Development mode with auto-reload:

```bash
npm run dev
```

Run the integration test suite:

```bash
npm test
```

## Configuration

Copy `.env.example` to `.env` or export environment variables directly:

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP listen port |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `NODE_ENV` | `development` | Set to `production` for strict secret validation |
| `DB_PATH` | `./data/saas.sqlite` | SQLite database file path (or `:memory:`) |
| `DJONG_SECRET` | Ephemeral in dev | Required in production (minimum 16 random bytes) for JWT signing |
| `BILLING_WEBHOOK_SECRET` | Ephemeral in dev | Required in production for webhook HMAC-SHA256 verification |
| `MCP_AUTH_TOKEN` | Empty | Optional bearer token to guard `/__djong/mcp` |

In `NODE_ENV=production`, the server refuses to start if `DJONG_SECRET` or `BILLING_WEBHOOK_SECRET` is missing, shorter than 16 characters, or set to a placeholder value.

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | SaaS Dashboard UI |
| `GET` | `/__djong/health` | Health check and DB connectivity status |
| `GET` | `/__djong/live` | Server-Sent Events stream for live audit updates |
| `POST` | `/__djong/mcp` | Model Context Protocol (JSON-RPC 2.0) endpoint |
| `POST` | `/api/auth/register` | Register user, create default workspace, return JWT |
| `POST` | `/api/auth/login` | Authenticate with password and optional `totpCode` |
| `POST` | `/api/auth/logout` | Revoke current JWT `jti` |
| `GET` | `/api/auth/me` | Return authenticated user profile and memberships |
| `POST` | `/api/auth/totp/setup` | Generate RFC 6238 TOTP secret |
| `POST` | `/api/auth/totp/enable` | Verify TOTP code and enable 2FA |
| `GET` | `/api/workspaces` | List workspaces for authenticated user |
| `POST` | `/api/workspaces` | Create a new tenant workspace |
| `POST` | `/api/workspaces/:id/members` | Add or update member role (`admin` or `owner` required) |
| `GET` | `/api/keys?workspaceId=...` | List workspace API keys |
| `POST` | `/api/keys` | Generate hashed API key (`admin` or `owner` required) |
| `DELETE` | `/api/keys/:id?workspaceId=...` | Revoke an API key (`admin` or `owner` required) |
| `GET` | `/api/keys/verify` | Validate an API key passed via `X-API-Key` header |
| `POST` | `/api/billing/webhook` | Process signed Stripe/Midtrans/Xendit billing webhook |
| `GET` | `/api/billing/status?workspaceId=...` | Get current plan, limits, and resource usage |
| `GET` | `/api/audit?workspaceId=...` | Query workspace audit logs |

## Docker Deployment

```bash
export DJONG_SECRET=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")
export BILLING_WEBHOOK_SECRET=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")
docker compose up --build
```

## Integrating with the Djong Ecosystem

`djong-saas-kit` runs standalone with zero dependencies, and is structured to drop cleanly into published Djong packages when you need additional capabilities:

- **`djongjs`**: Replace or wrap `src/server.js` routing with DjongJS file-based routing, RPC procedures, and server islands.
- **`@djong/ui`**: Swap the zero-dependency HTML/CSS dashboard in `src/ui.js` for `@djong/ui` component primitives while keeping the same REST and SSE endpoints.
- **`@djong/ai-sdk`**: Connect AI agents directly to `POST /__djong/mcp` or build workspace-scoped AI endpoints backed by `api_keys` and `plan_check`.
- **`@djong/cron`**: Schedule recurring jobs (such as pruning old `audit_logs`, syncing subscription states, or sending usage digests) using the exported `createDatabase` layer in `src/db.js`.

## Project Structure

```text
djong-saas-kit/
├── src/
│   ├── auth.js       # scrypt, JWT + jti revocation, TOTP 2FA, lockout, RBAC, API keys
│   ├── billing.js    # HMAC webhook verification, idempotency, provider normalization, quotas
│   ├── db.js         # node:sqlite schema and repository layer
│   ├── mcp.js        # JSON-RPC 2.0 MCP tools (workspace_stats, audit_log_query, plan_check)
│   ├── server.js     # HTTP server, routes, security headers, SSE, createSaaSServer() factory
│   └── ui.js         # Zero-dependency dashboard HTML, CSS, and client JS
├── tests/
│   └── saas.test.js  # node:test integration suite
├── Dockerfile
├── docker-compose.yml
├── .env.example
└── package.json
```

## License

MIT
