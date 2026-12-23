import { timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { createDatabase } from './db.js';
import {
  createAuthManager,
  generateApiKey,
  generateTotpSecret,
  hashApiKey,
  hashPassword,
  isAccountLocked,
  recordFailedLogin,
  requireWorkspaceRole,
  resetFailedLogins,
  resolveRuntimeSecret,
  verifyPassword,
  verifyTotpCode,
} from './auth.js';
import { checkPlanQuota, getWorkspacePlanUsage, processBillingWebhook } from './billing.js';
import { handleMcpRequest } from './mcp.js';
import { DASHBOARD_CSS, DASHBOARD_JS, renderDashboardHtml } from './ui.js';

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

/**
 * Attaches strict security headers (CSP, HSTS, frame protection, MIME sniffing,
 * referrer, and permissions policies) to an HTTP response.
 *
 * @param {import('node:http').ServerResponse} res - Outgoing HTTP response object.
 */
function applySecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

/**
 * Serializes a value as JSON and sends it with security headers.
 *
 * @param {import('node:http').ServerResponse} res - Outgoing HTTP response object.
 * @param {number} statusCode - HTTP status code.
 * @param {*} data - JSON-serializable response payload.
 */
function sendJson(res, statusCode, data) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

/**
 * Sends a text or static asset response with security headers and an explicit content type.
 *
 * @param {import('node:http').ServerResponse} res - Outgoing HTTP response object.
 * @param {number} statusCode - HTTP status code.
 * @param {string} contentType - MIME content type header value.
 * @param {string|Buffer} body - Response body content.
 */
function sendText(res, statusCode, contentType, body) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': contentType });
  res.end(body);
}

/**
 * Reads the complete raw request body into a `Buffer`, enforcing the 1 MiB size limit.
 *
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request stream.
 * @returns {Promise<Buffer>} Complete request body bytes.
 * @throws {Error} With `statusCode = 413` if the body exceeds `MAX_BODY_BYTES`.
 */
async function readRawBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      const err = new Error('Payload too large.');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/**
 * Reads and parses a JSON request body, returning an empty object for empty payloads.
 *
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request stream.
 * @returns {Promise<object>} Parsed JSON payload.
 * @throws {Error} With `statusCode = 400` if the payload is not valid JSON, or `413` if too large.
 */
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitizeJson(value) {
  if (Array.isArray(value)) return value.map(sanitizeJson);
  if (value && typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (DANGEROUS_KEYS.has(k)) continue;
      clean[k] = sanitizeJson(v);
    }
    return clean;
  }
  return value;
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function safeDecodeParam(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    const err = new Error('Invalid URL parameter encoding.');
    err.statusCode = 400;
    throw err;
  }
}

async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (raw.length === 0) return {};
  try {
    return sanitizeJson(JSON.parse(raw.toString('utf8')));
  } catch {
    const err = new Error('Invalid JSON request body.');
    err.statusCode = 400;
    throw err;
  }
}

/**
 * Extracts the client IP address from `X-Forwarded-For` or the underlying socket.
 *
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request.
 * @returns {string|null} Client IP address, or `null` if unavailable.
 */
function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || null;
}

/**
 * Extracts the Bearer token from the request `Authorization` header.
 *
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request.
 * @returns {string|null} Bearer token string, or `null` if absent or malformed.
 */
function getBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

/**
 * Strips sensitive fields from a database user row before returning it to API clients.
 *
 * @param {object|null} user - Raw user record from SQLite.
 * @returns {{ id: string, email: string, name: string, totpEnabled: boolean, createdAt: string }|null} Public user representation or `null`.
 */
function sanitizeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    totpEnabled: Boolean(user.totp_enabled),
    createdAt: user.created_at,
  };
}

/**
 * Generates a URL-safe workspace slug with a random 5-character suffix.
 *
 * @param {string} name - Human-readable workspace name.
 * @returns {string} Unique-ish lowercase slug.
 */
function slugifyWorkspace(name) {
  const base = String(name || 'workspace')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  const suffix = Math.random().toString(36).slice(2, 7);
  return `${base || 'workspace'}-${suffix}`;
}

/**
 * Creates and wires the multi-tenant Djong SaaS HTTP server, SQLite database,
 * JWT authentication manager, SSE live stream, billing webhooks, and MCP endpoint.
 *
 * @param {object} [options={}] - Server configuration overrides.
 * @param {string} [options.nodeEnv] - Runtime environment (`development`, `production`, etc.).
 * @param {string} [options.dbPath] - SQLite database file path or `:memory:`.
 * @param {string} [options.secret] - JWT signing secret (defaults to `DJONG_SECRET`).
 * @param {string} [options.billingWebhookSecret] - Billing webhook HMAC secret (defaults to `BILLING_WEBHOOK_SECRET`).
 * @param {string} [options.mcpAuthToken] - Optional Bearer token protecting `/__djong/mcp`.
 * @returns {{ server: import('node:http').Server, db: object, auth: object, config: object, broadcastEvent: Function, listen: Function, close: Function }} Configured SaaS server handle.
 */
export function createSaaSServer(options = {}) {
  const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const dbPath = options.dbPath ?? process.env.DB_PATH ?? './data/saas.sqlite';
  const jwtSecretInfo = resolveRuntimeSecret({
    envValue: options.secret ?? process.env.DJONG_SECRET,
    nodeEnv,
    name: 'DJONG_SECRET',
  });
  const webhookSecretInfo = resolveRuntimeSecret({
    envValue: options.billingWebhookSecret ?? process.env.BILLING_WEBHOOK_SECRET,
    nodeEnv,
    name: 'BILLING_WEBHOOK_SECRET',
  });
  const mcpAuthToken = options.mcpAuthToken ?? process.env.MCP_AUTH_TOKEN ?? '';

  const db = createDatabase(dbPath);
  const auth = createAuthManager({ secret: jwtSecretInfo.value });
  const startedAt = Date.now();

  const sseClients = new Set();

  function broadcastEvent(eventName, payload) {
    const dataStr = JSON.stringify(payload);
    for (const client of sseClients) {
      if (client.workspaceId && payload?.workspace_id && client.workspaceId !== payload.workspace_id) {
        continue;
      }
      try {
        client.res.write(`event: ${eventName}\ndata: ${dataStr}\n\n`);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  function recordAudit(entry) {
    const log = db.createAuditLog(entry);
    broadcastEvent('audit.created', log);
    return log;
  }

  function authenticateRequest(req) {
    const token = getBearerToken(req);
    if (!token) return null;
    const claims = auth.verifyToken(token);
    if (!claims?.sub) return null;
    const user = db.getUserById(claims.sub);
    if (!user) return null;
    return { user, claims, token };
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = req.method || 'GET';
    const ipAddress = getClientIp(req);

    try {
      // Static UI & Assets
      if (method === 'GET' && pathname === '/') {
        return sendText(res, 200, 'text/html; charset=utf-8', renderDashboardHtml());
      }
      if (method === 'GET' && pathname === '/__djong/ui.css') {
        return sendText(res, 200, 'text/css; charset=utf-8', DASHBOARD_CSS);
      }
      if (method === 'GET' && pathname === '/__djong/ui.js') {
        return sendText(res, 200, 'application/javascript; charset=utf-8', DASHBOARD_JS);
      }

      // Health check
      if (method === 'GET' && pathname === '/__djong/health') {
        const dbOk = db.ping();
        return sendJson(res, dbOk ? 200 : 503, {
          status: dbOk ? 'ok' : 'degraded',
          service: 'djong-saas-kit',
          db: dbOk ? 'ok' : 'error',
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          timestamp: new Date().toISOString(),
        });
      }

      // Live SSE stream
      if (method === 'GET' && pathname === '/__djong/live') {
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        const client = {
          res,
          workspaceId: url.searchParams.get('workspaceId') || null,
        };
        sseClients.add(client);
        res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);

        const heartbeat = setInterval(() => {
          try {
            res.write(': heartbeat\n\n');
          } catch {
            clearInterval(heartbeat);
            sseClients.delete(client);
          }
        }, 25000);
        heartbeat.unref();

        req.on('close', () => {
          clearInterval(heartbeat);
          sseClients.delete(client);
        });
        return;
      }

      // Built-in MCP JSON-RPC 2.0 endpoint
      if (method === 'POST' && pathname === '/__djong/mcp') {
        if (mcpAuthToken) {
          const bearer = getBearerToken(req);
          if (!timingSafeStringEqual(bearer, mcpAuthToken)) {
            return sendJson(res, 401, { error: 'Unauthorized MCP request.' });
          }
        }
        const body = await readJsonBody(req);
        const result = handleMcpRequest({ db, body });
        if (result.payload === null) {
          applySecurityHeaders(res);
          res.writeHead(result.statusCode);
          res.end();
          return;
        }
        return sendJson(res, result.statusCode, result.payload);
      }

      // Auth: Register
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !email.includes('@') || !name || password.length < 8) {
          return sendJson(res, 400, {
            error: 'Valid email, name, and password (minimum 8 characters) are required.',
          });
        }

        if (db.getUserByEmail(email)) {
          return sendJson(res, 409, { error: 'An account with this email already exists.' });
        }

        const user = db.createUser({
          email,
          name,
          passwordHash: hashPassword(password),
        });

        const workspace = db.createWorkspace({
          name: `${name}'s Workspace`,
          slug: slugifyWorkspace(name),
          ownerId: user.id,
        });

        recordAudit({
          workspaceId: workspace.id,
          actorUserId: user.id,
          action: 'auth.registered',
          targetType: 'user',
          targetId: user.id,
          ipAddress,
        });

        const { token, claims } = auth.signToken({ sub: user.id, email: user.email });
        return sendJson(res, 201, {
          token,
          expiresAt: claims.exp,
          user: sanitizeUser(user),
          workspace,
        });
      }

      // Auth: Login
      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const totpCode = typeof body.totpCode === 'string' ? body.totpCode : '';

        const user = db.getUserByEmail(email);
        if (!user) {
          return sendJson(res, 401, { error: 'Invalid credentials.' });
        }

        if (isAccountLocked(user)) {
          return sendJson(res, 429, {
            error: 'Account temporarily locked due to repeated failed login attempts.',
            lockedUntil: user.locked_until,
          });
        }

        if (!verifyPassword(password, user.password_hash)) {
          const sec = recordFailedLogin(db, user);
          return sendJson(res, sec.lockedUntil ? 429 : 401, {
            error: sec.lockedUntil
              ? 'Account temporarily locked due to repeated failed login attempts.'
              : 'Invalid credentials.',
          });
        }

        if (user.totp_enabled && !verifyTotpCode(user.totp_secret, totpCode)) {
          return sendJson(res, 401, { error: 'Valid TOTP code is required.', totpRequired: true });
        }

        resetFailedLogins(db, user.id);

        const workspaces = db.listWorkspacesForUser(user.id);
        if (workspaces[0]) {
          recordAudit({
            workspaceId: workspaces[0].id,
            actorUserId: user.id,
            action: 'auth.login',
            targetType: 'user',
            targetId: user.id,
            ipAddress,
          });
        }

        const { token, claims } = auth.signToken({ sub: user.id, email: user.email });
        return sendJson(res, 200, {
          token,
          expiresAt: claims.exp,
          user: sanitizeUser(user),
        });
      }

      // Auth: Logout (JWT revocation)
      if (method === 'POST' && pathname === '/api/auth/logout') {
        const session = authenticateRequest(req);
        if (!session) {
          return sendJson(res, 401, { error: 'Authentication required.' });
        }
        auth.revokeToken(session.claims.jti, session.claims.exp);
        return sendJson(res, 200, { ok: true, revoked: true });
      }

      // Auth: Me
      if (method === 'GET' && pathname === '/api/auth/me') {
        const session = authenticateRequest(req);
        if (!session) {
          return sendJson(res, 401, { error: 'Authentication required.' });
        }
        const workspaces = db.listWorkspacesForUser(session.user.id);
        return sendJson(res, 200, {
          user: sanitizeUser(session.user),
          workspaces,
        });
      }

      // Auth: TOTP Setup & Enable
      if (method === 'POST' && pathname === '/api/auth/totp/setup') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const secret = generateTotpSecret();
        db.setUserTotp(session.user.id, { secret, enabled: false });
        const otpauthUrl = `otpauth://totp/DjongSaaS:${encodeURIComponent(session.user.email)}?secret=${secret}&issuer=DjongSaaS`;
        return sendJson(res, 200, { secret, otpauthUrl });
      }

      if (method === 'POST' && pathname === '/api/auth/totp/enable') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const body = await readJsonBody(req);
        if (!session.user.totp_secret || !verifyTotpCode(session.user.totp_secret, String(body.code || ''))) {
          return sendJson(res, 400, { error: 'Invalid TOTP verification code.' });
        }
        db.setUserTotp(session.user.id, { secret: session.user.totp_secret, enabled: true });
        return sendJson(res, 200, { ok: true, totpEnabled: true });
      }

      // Workspaces: List & Create
      if (method === 'GET' && pathname === '/api/workspaces') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        return sendJson(res, 200, { workspaces: db.listWorkspacesForUser(session.user.id) });
      }

      if (method === 'POST' && pathname === '/api/workspaces') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const body = await readJsonBody(req);
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        if (!name) {
          return sendJson(res, 400, { error: 'Workspace name is required.' });
        }
        const slug = typeof body.slug === 'string' && body.slug.trim() ? body.slug.trim() : slugifyWorkspace(name);
        if (db.getWorkspaceBySlug(slug)) {
          return sendJson(res, 409, { error: 'Workspace slug already in use.' });
        }
        const workspace = db.createWorkspace({ name, slug, ownerId: session.user.id });
        recordAudit({
          workspaceId: workspace.id,
          actorUserId: session.user.id,
          action: 'workspace.created',
          targetType: 'workspace',
          targetId: workspace.id,
          metadata: { name: workspace.name, slug: workspace.slug },
          ipAddress,
        });
        return sendJson(res, 201, { workspace });
      }

      // Workspace Members: Add/Update Role (RBAC: admin+)
      const memberMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/members$/);
      if (method === 'POST' && memberMatch) {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const workspaceId = safeDecodeParam(memberMatch[1]);
        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'admin');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const role = body.role === 'admin' || body.role === 'member' ? body.role : null;
        if (!email || !role) {
          return sendJson(res, 400, { error: 'Valid member email and role (admin or member) are required.' });
        }

        const targetUser = db.getUserByEmail(email);
        if (!targetUser) {
          return sendJson(res, 404, { error: 'Target user not found.' });
        }

        const existing = db.getMembership(workspaceId, targetUser.id);
        if (!existing) {
          const quota = checkPlanQuota(db, workspaceId, 'members');
          if (!quota.allowed) {
            return sendJson(res, 402, {
              error: `Plan limit reached for members (${quota.limits.maxMembers}). Upgrade subscription.`,
            });
          }
        }

        const membership = db.upsertMembership({ workspaceId, userId: targetUser.id, role });
        recordAudit({
          workspaceId,
          actorUserId: session.user.id,
          action: 'workspace.member_upserted',
          targetType: 'user',
          targetId: targetUser.id,
          metadata: { email: targetUser.email, role },
          ipAddress,
        });
        return sendJson(res, 200, { membership });
      }

      // API Key Verification endpoint (for external callers using X-API-Key)
      if (method === 'GET' && pathname === '/api/keys/verify') {
        const rawKey = req.headers['x-api-key'];
        if (typeof rawKey !== 'string' || !rawKey.trim()) {
          return sendJson(res, 401, { error: 'Missing X-API-Key header.' });
        }
        const keyRecord = db.findActiveApiKeyByHash(hashApiKey(rawKey.trim()));
        if (!keyRecord) {
          return sendJson(res, 401, { error: 'Invalid or revoked API key.' });
        }
        db.touchApiKeyUsage(keyRecord.id);
        return sendJson(res, 200, {
          valid: true,
          keyId: keyRecord.id,
          workspaceId: keyRecord.workspace_id,
          name: keyRecord.name,
        });
      }

      // API Keys: List & Create
      if (method === 'GET' && pathname === '/api/keys') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const workspaceId = url.searchParams.get('workspaceId') || '';
        if (!workspaceId) return sendJson(res, 400, { error: 'workspaceId query parameter is required.' });
        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'member');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        return sendJson(res, 200, { keys: db.listApiKeys(workspaceId) });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const body = await readJsonBody(req);
        const workspaceId = typeof body.workspaceId === 'string' ? body.workspaceId : '';
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        if (!workspaceId || !name) {
          return sendJson(res, 400, { error: 'workspaceId and name are required.' });
        }

        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'admin');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        const quota = checkPlanQuota(db, workspaceId, 'apiKeys');
        if (!quota.allowed) {
          return sendJson(res, 402, {
            error: `Plan limit reached for active API keys (${quota.limits.maxApiKeys}). Upgrade subscription.`,
          });
        }

        const { rawKey, keyPrefix, keyHash } = generateApiKey();
        const apiKey = db.createApiKey({
          workspaceId,
          name,
          keyPrefix,
          keyHash,
          createdBy: session.user.id,
        });

        recordAudit({
          workspaceId,
          actorUserId: session.user.id,
          action: 'api_key.created',
          targetType: 'api_key',
          targetId: apiKey.id,
          metadata: { name: apiKey.name, keyPrefix },
          ipAddress,
        });

        return sendJson(res, 201, { apiKey, rawKey });
      }

      const keyDeleteMatch = pathname.match(/^\/api\/keys\/([^/]+)$/);
      if (method === 'DELETE' && keyDeleteMatch) {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const keyId = safeDecodeParam(keyDeleteMatch[1]);
        const workspaceId = url.searchParams.get('workspaceId') || '';
        if (!workspaceId) return sendJson(res, 400, { error: 'workspaceId query parameter is required.' });

        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'admin');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        const revoked = db.revokeApiKey(keyId, workspaceId);
        if (!revoked) {
          return sendJson(res, 404, { error: 'Active API key not found.' });
        }
        recordAudit({
          workspaceId,
          actorUserId: session.user.id,
          action: 'api_key.revoked',
          targetType: 'api_key',
          targetId: keyId,
          ipAddress,
        });
        return sendJson(res, 200, { ok: true, revoked: true });
      }

      // Billing: Webhook & Status
      if (method === 'POST' && pathname === '/api/billing/webhook') {
        const rawBody = await readRawBody(req);
        const result = processBillingWebhook({
          db,
          rawBody,
          headers: req.headers,
          secret: webhookSecretInfo.value,
          ipAddress,
          onEvent: broadcastEvent,
        });
        return sendJson(res, result.statusCode, result);
      }

      if (method === 'GET' && pathname === '/api/billing/status') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const workspaceId = url.searchParams.get('workspaceId') || '';
        if (!workspaceId) return sendJson(res, 400, { error: 'workspaceId query parameter is required.' });
        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'member');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        return sendJson(res, 200, getWorkspacePlanUsage(db, workspaceId));
      }

      // Audit Logs
      if (method === 'GET' && pathname === '/api/audit') {
        const session = authenticateRequest(req);
        if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
        const workspaceId = url.searchParams.get('workspaceId') || '';
        if (!workspaceId) return sendJson(res, 400, { error: 'workspaceId query parameter is required.' });
        const guard = requireWorkspaceRole(db, workspaceId, session.user.id, 'member');
        if (!guard.ok) return sendJson(res, guard.statusCode, { error: guard.error });

        const limit = Number(url.searchParams.get('limit') || 50);
        const action = url.searchParams.get('action') || null;
        return sendJson(res, 200, {
          logs: db.listAuditLogs({ workspaceId, limit, action }),
        });
      }

      return sendJson(res, 404, { error: 'Route not found.' });
    } catch (err) {
      const statusCode = err.statusCode || 500;
      return sendJson(res, statusCode, {
        error: statusCode >= 500 ? 'Internal server error.' : err.message,
      });
    }
  });

  function listen(port = Number(process.env.PORT || 3000), host = process.env.HOST || '127.0.0.1') {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        const address = server.address();
        resolve({
          host: typeof address === 'object' && address ? address.address : host,
          port: typeof address === 'object' && address ? address.port : port,
        });
      });
    });
  }

  function close() {
    for (const client of sseClients) {
      try {
        client.res.end();
      } catch {
        // Ignore
      }
    }
    sseClients.clear();
    return new Promise((resolve) => {
      server.close(() => {
        db.close();
        resolve();
      });
    });
  }

  return {
    server,
    db,
    auth,
    config: {
      nodeEnv,
      dbPath,
      jwtSecretEphemeral: jwtSecretInfo.ephemeral,
      billingWebhookSecret: webhookSecretInfo.value,
      billingWebhookSecretEphemeral: webhookSecretInfo.ephemeral,
    },
    broadcastEvent,
    listen,
    close,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const app = createSaaSServer();
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';

  app
    .listen(port, host)
    .then((addr) => {
      console.log(`djong-saas-kit listening on http://${addr.host}:${addr.port}`);
      if (app.config.jwtSecretEphemeral) {
        console.log('Notice: DJONG_SECRET not set; using ephemeral development secret.');
      }
      if (app.config.billingWebhookSecretEphemeral) {
        console.log('Notice: BILLING_WEBHOOK_SECRET not set; using ephemeral development secret.');
      }
    })
    .catch((err) => {
      console.error('Failed to start server:', err.message);
      process.exit(1);
    });

  const shutdown = async () => {
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
