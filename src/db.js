import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

/**
 * Opens or initializes the SQLite database using Node's built-in `node:sqlite`,
 * runs schema migrations, and returns a repository interface for all SaaS entities.
 *
 * @param {string} [dbPath=':memory:'] - File path for the SQLite database, or `':memory:'` for an ephemeral instance.
 * @returns {object} Database repository object with the underlying `sqlite` handle and CRUD methods.
 */
export function createDatabase(dbPath = ':memory:') {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }

  const sqlite = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    sqlite.exec('PRAGMA journal_mode = WAL;');
  }
  sqlite.exec('PRAGMA foreign_keys = ON;');

  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS workspaces (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT UNIQUE NOT NULL,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS memberships (
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
      created_at TEXT NOT NULL,
      PRIMARY KEY (workspace_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT UNIQUE NOT NULL,
      created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      last_used_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS subscriptions (
      workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
      plan TEXT NOT NULL CHECK(plan IN ('free', 'pro', 'enterprise')),
      status TEXT NOT NULL DEFAULT 'active',
      provider TEXT,
      external_customer_id TEXT,
      external_subscription_id TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhook_events (
      event_id TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      event_type TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      processed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
      actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL,
      target_type TEXT,
      target_id TEXT,
      metadata TEXT,
      ip_address TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id);
    CREATE INDEX IF NOT EXISTS idx_api_keys_workspace ON api_keys(workspace_id);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_workspace_created ON audit_logs(workspace_id, created_at DESC);
  `);

  const nowIso = () => new Date().toISOString();

  return {
    sqlite,

    close() {
      sqlite.close();
    },

    ping() {
      const row = sqlite.prepare('SELECT 1 AS ok').get();
      return row?.ok === 1;
    },

    // Users
    createUser({ email, name, passwordHash }) {
      const id = randomUUID();
      const createdAt = nowIso();
      sqlite
        .prepare(
          `INSERT INTO users (id, email, name, password_hash, created_at)
           VALUES (?, ?, ?, ?, ?)`
        )
        .run(id, email.toLowerCase().trim(), name.trim(), passwordHash, createdAt);
      return this.getUserById(id);
    },

    getUserByEmail(email) {
      return (
        sqlite
          .prepare('SELECT * FROM users WHERE email = ?')
          .get(email.toLowerCase().trim()) || null
      );
    },

    getUserById(id) {
      return sqlite.prepare('SELECT * FROM users WHERE id = ?').get(id) || null;
    },

    updateUserLoginSecurity(userId, { failedAttempts, lockedUntil }) {
      sqlite
        .prepare(
          'UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?'
        )
        .run(failedAttempts, lockedUntil ?? null, userId);
    },

    setUserTotp(userId, { secret, enabled }) {
      sqlite
        .prepare('UPDATE users SET totp_secret = ?, totp_enabled = ? WHERE id = ?')
        .run(secret, enabled ? 1 : 0, userId);
      return this.getUserById(userId);
    },

    // Workspaces & Memberships
    createWorkspace({ name, slug, ownerId }) {
      const id = randomUUID();
      const createdAt = nowIso();
      const normalizedSlug = slug
        .toLowerCase()
        .trim()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '');

      sqlite
        .prepare(
          `INSERT INTO workspaces (id, name, slug, owner_id, created_at)
           VALUES (?, ?, ?, ?, ?)`
        )
        .run(id, name.trim(), normalizedSlug, ownerId, createdAt);

      sqlite
        .prepare(
          `INSERT INTO memberships (workspace_id, user_id, role, created_at)
           VALUES (?, ?, 'owner', ?)`
        )
        .run(id, ownerId, createdAt);

      sqlite
        .prepare(
          `INSERT INTO subscriptions (workspace_id, plan, status, provider, updated_at)
           VALUES (?, 'free', 'active', 'system', ?)`
        )
        .run(id, createdAt);

      return this.getWorkspaceById(id);
    },

    getWorkspaceById(id) {
      return (
        sqlite
          .prepare(
            `SELECT w.*, s.plan, s.status AS subscription_status, s.provider AS billing_provider
             FROM workspaces w
             LEFT JOIN subscriptions s ON s.workspace_id = w.id
             WHERE w.id = ?`
          )
          .get(id) || null
      );
    },

    getWorkspaceBySlug(slug) {
      return (
        sqlite
          .prepare('SELECT * FROM workspaces WHERE slug = ?')
          .get(slug.toLowerCase().trim()) || null
      );
    },

    listWorkspacesForUser(userId) {
      return sqlite
        .prepare(
          `SELECT w.id, w.name, w.slug, w.owner_id, w.created_at,
                  m.role,
                  COALESCE(s.plan, 'free') AS plan,
                  COALESCE(s.status, 'active') AS subscription_status
           FROM memberships m
           JOIN workspaces w ON w.id = m.workspace_id
           LEFT JOIN subscriptions s ON s.workspace_id = w.id
           WHERE m.user_id = ?
           ORDER BY w.created_at ASC`
        )
        .all(userId);
    },

    getMembership(workspaceId, userId) {
      return (
        sqlite
          .prepare(
            'SELECT * FROM memberships WHERE workspace_id = ? AND user_id = ?'
          )
          .get(workspaceId, userId) || null
      );
    },

    upsertMembership({ workspaceId, userId, role }) {
      const createdAt = nowIso();
      sqlite
        .prepare(
          `INSERT INTO memberships (workspace_id, user_id, role, created_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role`
        )
        .run(workspaceId, userId, role, createdAt);
      return this.getMembership(workspaceId, userId);
    },

    countWorkspaceMembers(workspaceId) {
      const row = sqlite
        .prepare('SELECT COUNT(*) AS count FROM memberships WHERE workspace_id = ?')
        .get(workspaceId);
      return Number(row?.count || 0);
    },

    // API Keys
    createApiKey({ workspaceId, name, keyPrefix, keyHash, createdBy }) {
      const id = randomUUID();
      const createdAt = nowIso();
      sqlite
        .prepare(
          `INSERT INTO api_keys (id, workspace_id, name, key_prefix, key_hash, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(id, workspaceId, name.trim(), keyPrefix, keyHash, createdBy, createdAt);
      return this.getApiKeyById(id);
    },

    getApiKeyById(id) {
      return (
        sqlite
          .prepare(
            `SELECT id, workspace_id, name, key_prefix, created_by, last_used_at, revoked_at, created_at
             FROM api_keys WHERE id = ?`
          )
          .get(id) || null
      );
    },

    findActiveApiKeyByHash(keyHash) {
      return (
        sqlite
          .prepare(
            `SELECT id, workspace_id, name, key_prefix, created_by, last_used_at, created_at
             FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL`
          )
          .get(keyHash) || null
      );
    },

    touchApiKeyUsage(id) {
      sqlite
        .prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
        .run(nowIso(), id);
    },

    listApiKeys(workspaceId) {
      return sqlite
        .prepare(
          `SELECT id, workspace_id, name, key_prefix, created_by, last_used_at, revoked_at, created_at
           FROM api_keys
           WHERE workspace_id = ?
           ORDER BY created_at DESC`
        )
        .all(workspaceId);
    },

    countActiveApiKeys(workspaceId) {
      const row = sqlite
        .prepare(
          'SELECT COUNT(*) AS count FROM api_keys WHERE workspace_id = ? AND revoked_at IS NULL'
        )
        .get(workspaceId);
      return Number(row?.count || 0);
    },

    revokeApiKey(id, workspaceId) {
      const result = sqlite
        .prepare(
          'UPDATE api_keys SET revoked_at = ? WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL'
        )
        .run(nowIso(), id, workspaceId);
      return result.changes > 0;
    },

    // Subscriptions & Webhook Events
    getSubscription(workspaceId) {
      return (
        sqlite
          .prepare('SELECT * FROM subscriptions WHERE workspace_id = ?')
          .get(workspaceId) || null
      );
    },

    upsertSubscription({
      workspaceId,
      plan,
      status = 'active',
      provider = 'manual',
      externalCustomerId = null,
      externalSubscriptionId = null,
    }) {
      const updatedAt = nowIso();
      sqlite
        .prepare(
          `INSERT INTO subscriptions (
             workspace_id, plan, status, provider, external_customer_id, external_subscription_id, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(workspace_id) DO UPDATE SET
             plan = excluded.plan,
             status = excluded.status,
             provider = excluded.provider,
             external_customer_id = COALESCE(excluded.external_customer_id, subscriptions.external_customer_id),
             external_subscription_id = COALESCE(excluded.external_subscription_id, subscriptions.external_subscription_id),
             updated_at = excluded.updated_at`
        )
        .run(
          workspaceId,
          plan,
          status,
          provider,
          externalCustomerId,
          externalSubscriptionId,
          updatedAt
        );
      return this.getSubscription(workspaceId);
    },

    hasWebhookEvent(eventId) {
      const row = sqlite
        .prepare('SELECT event_id FROM webhook_events WHERE event_id = ?')
        .get(eventId);
      return Boolean(row);
    },

    recordWebhookEvent({ eventId, provider, eventType, payloadHash }) {
      sqlite
        .prepare(
          `INSERT INTO webhook_events (event_id, provider, event_type, payload_hash, processed_at)
           VALUES (?, ?, ?, ?, ?)`
        )
        .run(eventId, provider, eventType, payloadHash, nowIso());
    },

    // Audit Logs
    createAuditLog({
      workspaceId = null,
      actorUserId = null,
      action,
      targetType = null,
      targetId = null,
      metadata = null,
      ipAddress = null,
    }) {
      const id = randomUUID();
      const createdAt = nowIso();
      const serializedMeta =
        metadata == null ? null : typeof metadata === 'string' ? metadata : JSON.stringify(metadata);
      sqlite
        .prepare(
          `INSERT INTO audit_logs (
             id, workspace_id, actor_user_id, action, target_type, target_id, metadata, ip_address, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          workspaceId,
          actorUserId,
          action,
          targetType,
          targetId,
          serializedMeta,
          ipAddress,
          createdAt
        );
      return sqlite.prepare('SELECT * FROM audit_logs WHERE id = ?').get(id);
    },

    listAuditLogs({ workspaceId, limit = 50, action = null }) {
      const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
      if (action) {
        return sqlite
          .prepare(
            `SELECT a.*, u.email AS actor_email
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.actor_user_id
             WHERE a.workspace_id = ? AND a.action = ?
             ORDER BY a.created_at DESC
             LIMIT ?`
          )
          .all(workspaceId, action, safeLimit);
      }
      return sqlite
        .prepare(
          `SELECT a.*, u.email AS actor_email
           FROM audit_logs a
           LEFT JOIN users u ON u.id = a.actor_user_id
           WHERE a.workspace_id = ?
           ORDER BY a.created_at DESC
           LIMIT ?`
        )
        .all(workspaceId, safeLimit);
    },

    countAuditLogs(workspaceId) {
      const row = sqlite
        .prepare('SELECT COUNT(*) AS count FROM audit_logs WHERE workspace_id = ?')
        .get(workspaceId);
      return Number(row?.count || 0);
    },
  };
}
