import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const PLAN_LIMITS = Object.freeze({
  free: Object.freeze({
    name: 'Free',
    priceMonthlyUsd: 0,
    maxMembers: 3,
    maxApiKeys: 2,
    maxMonthlyEvents: 1000,
  }),
  pro: Object.freeze({
    name: 'Pro',
    priceMonthlyUsd: 49,
    maxMembers: 25,
    maxApiKeys: 25,
    maxMonthlyEvents: 100000,
  }),
  enterprise: Object.freeze({
    name: 'Enterprise',
    priceMonthlyUsd: 299,
    maxMembers: 500,
    maxApiKeys: 250,
    maxMonthlyEvents: 5000000,
  }),
});

/**
 * Returns the quota and pricing configuration for a given subscription plan,
 * defaulting to the `free` plan when unrecognized.
 *
 * @param {string} plan - Plan identifier (`free`, `pro`, or `enterprise`).
 * @returns {{ name: string, priceMonthlyUsd: number, maxMembers: number, maxApiKeys: number, maxMonthlyEvents: number }} Frozen plan configuration object.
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

export function getPlanConfig(plan) {
  return Object.hasOwn(PLAN_LIMITS, plan) ? PLAN_LIMITS[plan] : PLAN_LIMITS.free;
}

/**
 * Generates an HMAC-SHA256 webhook signature header for a raw payload.
 * Produces a Stripe-style `t=<timestamp>,v1=<hex>` signature when a timestamp is supplied,
 * or `sha256=<hex>` otherwise.
 *
 * @param {Buffer|string} rawBody - Raw request body to sign.
 * @param {string} secret - Shared webhook signing secret.
 * @param {number|string|null} [timestamp=null] - Optional Unix timestamp in seconds for replay-protected signatures.
 * @returns {string} Formatted signature header value.
 */
export function signWebhookPayload(rawBody, secret, timestamp = null) {
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody);
  if (timestamp !== null && timestamp !== undefined) {
    const sig = createHmac('sha256', secret)
      .update(`${timestamp}.${bodyStr}`)
      .digest('hex');
    return `t=${timestamp},v1=${sig}`;
  }
  const sig = createHmac('sha256', secret).update(bodyStr).digest('hex');
  return `sha256=${sig}`;
}

/**
 * Verifies an incoming webhook HMAC-SHA256 signature in constant time.
 * Supports Stripe-style timestamped signatures (`t=...,v1=...`) with replay tolerance
 * as well as `sha256=<hex>` and raw hex digests.
 *
 * @param {Buffer|string} rawBody - Raw webhook request body.
 * @param {string} signatureHeader - Signature header value from the incoming request.
 * @param {string} secret - Shared webhook signing secret.
 * @param {object} [options] - Verification timing options.
 * @param {number} [options.toleranceSec=300] - Maximum allowed timestamp skew in seconds.
 * @param {number} [options.nowSec] - Current Unix timestamp in seconds.
 * @returns {boolean} True if the signature is valid and within the allowed time window.
 */
export function verifyWebhookSignature(rawBody, signatureHeader, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string' || !secret) {
    return false;
  }

  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody);
  const header = signatureHeader.trim();

  // Stripe-style: t=<unix>,v1=<hex>
  if (header.includes('t=') && header.includes('v1=')) {
    const parts = Object.fromEntries(
      header.split(',').map((pair) => {
        const idx = pair.indexOf('=');
        return idx === -1 ? [pair.trim(), ''] : [pair.slice(0, idx).trim(), pair.slice(idx + 1).trim()];
      })
    );
    const ts = Number(parts.t);
    if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
      return false;
    }
    const expected = createHmac('sha256', secret).update(`${parts.t}.${bodyStr}`).digest('hex');
    return constantTimeHexEqual(expected, parts.v1);
  }

  // Generic / Midtrans / Xendit HMAC-SHA256: "sha256=<hex>" or raw "<hex>"
  const providedHex = header.startsWith('sha256=') ? header.slice(7).trim() : header;
  const expectedHex = createHmac('sha256', secret).update(bodyStr).digest('hex');
  return constantTimeHexEqual(expectedHex, providedHex);
}

/**
 * Compares two hexadecimal digest strings in constant time to prevent timing attacks.
 *
 * @param {string} expectedHex - Expected lowercase or uppercase hex string.
 * @param {string} providedHex - Caller-supplied hex string to validate.
 * @returns {boolean} True if both strings are valid equal-length hex digests with identical bytes.
 */
function constantTimeHexEqual(expectedHex, providedHex) {
  if (typeof providedHex !== 'string' || !/^[a-f0-9]+$/i.test(providedHex)) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), 'hex');
  const b = Buffer.from(providedHex.toLowerCase(), 'hex');
  if (a.length === 0 || a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * Normalizes a raw plan identifier to a supported plan name (`free`, `pro`, or `enterprise`).
 *
 * @param {string} rawPlan - Unnormalized plan name from a webhook or external payload.
 * @returns {'free'|'pro'|'enterprise'|null} Normalized plan name, or `null` if unrecognized.
 */
function normalizePlanName(rawPlan) {
  const val = String(rawPlan || '').toLowerCase().trim();
  if (val === 'pro' || val === 'enterprise' || val === 'free') {
    return val;
  }
  return null;
}

/**
 * Normalizes Stripe, Midtrans, Xendit, or generic Djong billing webhook payloads.
 */
export function normalizeWebhookEvent(payload, providerHint = '') {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Webhook payload must be a JSON object.');
  }

  const hint = String(providerHint || payload.provider || '').toLowerCase().trim();

  // Stripe-style event: { id, type, data: { object: { metadata: { workspace_id, plan }, customer, id, status } } }
  if (payload.data?.object && typeof payload.type === 'string') {
    const obj = payload.data.object;
    const meta = obj.metadata || {};
    const workspaceId = meta.workspace_id || meta.workspaceId || obj.client_reference_id;
    let plan = normalizePlanName(meta.plan);
    let status = obj.status || 'active';

    if (payload.type.includes('deleted') || payload.type.includes('canceled')) {
      plan = 'free';
      status = 'canceled';
    } else if (!plan && payload.type.includes('subscription')) {
      plan = 'pro';
    }

    return {
      eventId: String(payload.id || ''),
      provider: hint || 'stripe',
      eventType: payload.type,
      workspaceId: workspaceId ? String(workspaceId) : null,
      plan,
      status,
      externalCustomerId: obj.customer ? String(obj.customer) : null,
      externalSubscriptionId: obj.id ? String(obj.id) : null,
    };
  }

  // Midtrans-style event: { order_id, transaction_id, transaction_status, metadata: { workspace_id, plan } }
  if (payload.transaction_status && (payload.order_id || payload.transaction_id)) {
    const meta = payload.metadata || {};
    const txStatus = String(payload.transaction_status).toLowerCase();
    const settled = txStatus === 'settlement' || txStatus === 'capture';
    return {
      eventId: String(payload.transaction_id || `${payload.order_id}:${txStatus}`),
      provider: hint || 'midtrans',
      eventType: `midtrans.${txStatus}`,
      workspaceId: meta.workspace_id || meta.workspaceId || null,
      plan: settled ? normalizePlanName(meta.plan || 'pro') : 'free',
      status: settled ? 'active' : txStatus,
      externalCustomerId: meta.customer_id || null,
      externalSubscriptionId: String(payload.order_id || ''),
    };
  }

  // Xendit-style event: { id, external_id, status, metadata: { workspace_id, plan } }
  if (payload.external_id && payload.status) {
    const meta = payload.metadata || {};
    const xStatus = String(payload.status).toUpperCase();
    const paid = xStatus === 'PAID' || xStatus === 'SETTLED';
    return {
      eventId: String(payload.id || `${payload.external_id}:${xStatus}`),
      provider: hint || 'xendit',
      eventType: `xendit.${xStatus.toLowerCase()}`,
      workspaceId: meta.workspace_id || meta.workspaceId || null,
      plan: paid ? normalizePlanName(meta.plan || 'pro') : 'free',
      status: paid ? 'active' : xStatus.toLowerCase(),
      externalCustomerId: payload.payer_email || null,
      externalSubscriptionId: String(payload.external_id),
    };
  }

  // Generic Djong webhook event: { id, type, workspaceId, plan, status }
  return {
    eventId: String(payload.id || payload.eventId || ''),
    provider: hint || 'generic',
    eventType: String(payload.type || payload.eventType || 'subscription.updated'),
    workspaceId: payload.workspaceId || payload.workspace_id || null,
    plan: normalizePlanName(payload.plan),
    status: String(payload.status || 'active'),
    externalCustomerId: payload.customerId || null,
    externalSubscriptionId: payload.subscriptionId || null,
  };
}

/**
 * Validates, deduplicates, and applies an incoming billing provider webhook,
 * updating the workspace subscription and recording an audit log entry.
 *
 * @param {object} params - Webhook processing inputs.
 * @param {object} params.db - Database instance returned by `createDatabase`.
 * @param {Buffer|string} params.rawBody - Raw HTTP request body bytes.
 * @param {Record<string, string>} params.headers - Lowercase HTTP request headers.
 * @param {string} params.secret - Shared HMAC webhook signing secret.
 * @param {string|null} [params.ipAddress=null] - Originating client IP address for audit logging.
 * @param {Function|null} [params.onEvent=null] - Optional callback invoked with `(eventName, payload)` on success.
 * @returns {{ ok: boolean, statusCode: number, eventId?: string, subscription?: object, error?: string, code?: string }} Processing outcome.
 */
export function processBillingWebhook({ db, rawBody, headers, secret, ipAddress = null, onEvent = null }) {
  const sigHeader =
    headers['x-djong-signature'] ||
    headers['stripe-signature'] ||
    headers['x-webhook-signature'] ||
    headers['x-callback-signature'] ||
    '';

  if (!verifyWebhookSignature(rawBody, sigHeader, secret)) {
    return {
      ok: false,
      statusCode: 401,
      error: 'Invalid webhook signature.',
      code: 'INVALID_SIGNATURE',
    };
  }

  let parsed;
  try {
    parsed = sanitizeJson(JSON.parse(Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody)));
  } catch {
    return {
      ok: false,
      statusCode: 400,
      error: 'Malformed JSON webhook body.',
      code: 'INVALID_JSON',
    };
  }

  const providerHint = headers['x-billing-provider'] || '';
  const event = normalizeWebhookEvent(parsed, providerHint);

  if (!event.eventId) {
    return {
      ok: false,
      statusCode: 400,
      error: 'Webhook event is missing a unique event id.',
      code: 'MISSING_EVENT_ID',
    };
  }

  if (db.hasWebhookEvent(event.eventId)) {
    return {
      ok: false,
      statusCode: 409,
      error: 'Duplicate webhook event rejected.',
      code: 'WEBHOOK_REPLAY',
      eventId: event.eventId,
    };
  }

  if (!event.workspaceId || !event.plan) {
    return {
      ok: false,
      statusCode: 400,
      error: 'Webhook event must specify a valid workspaceId and plan (free, pro, enterprise).',
      code: 'INVALID_EVENT_DATA',
    };
  }

  const workspace = db.getWorkspaceById(event.workspaceId);
  if (!workspace) {
    return {
      ok: false,
      statusCode: 404,
      error: 'Workspace not found for billing webhook.',
      code: 'WORKSPACE_NOT_FOUND',
    };
  }

  const payloadHash = createHash('sha256')
    .update(Buffer.isBuffer(rawBody) ? rawBody : String(rawBody))
    .digest('hex');

  db.recordWebhookEvent({
    eventId: event.eventId,
    provider: event.provider,
    eventType: event.eventType,
    payloadHash,
  });

  const subscription = db.upsertSubscription({
    workspaceId: event.workspaceId,
    plan: event.plan,
    status: event.status,
    provider: event.provider,
    externalCustomerId: event.externalCustomerId,
    externalSubscriptionId: event.externalSubscriptionId,
  });

  const audit = db.createAuditLog({
    workspaceId: event.workspaceId,
    actorUserId: null,
    action: 'billing.subscription_updated',
    targetType: 'subscription',
    targetId: event.workspaceId,
    metadata: {
      eventId: event.eventId,
      provider: event.provider,
      eventType: event.eventType,
      plan: subscription.plan,
      status: subscription.status,
    },
    ipAddress,
  });

  if (typeof onEvent === 'function') {
    onEvent('audit.created', audit);
    onEvent('billing.updated', subscription);
  }

  return {
    ok: true,
    statusCode: 200,
    eventId: event.eventId,
    subscription,
  };
}

/**
 * Aggregates a workspace's active subscription plan, configured limits, current resource usage,
 * and remaining quota allowance.
 *
 * @param {object} db - Database instance returned by `createDatabase`.
 * @param {string} workspaceId - Target workspace UUID.
 * @returns {{ plan: string, status: string, provider: string, limits: object, usage: { members: number, apiKeys: number, auditEvents: number }, remaining: { members: number, apiKeys: number } }} Plan usage summary.
 */
export function getWorkspacePlanUsage(db, workspaceId) {
  const subscription = db.getSubscription(workspaceId) || {
    workspace_id: workspaceId,
    plan: 'free',
    status: 'active',
    provider: 'system',
  };
  const limits = getPlanConfig(subscription.plan);
  const members = db.countWorkspaceMembers(workspaceId);
  const apiKeys = db.countActiveApiKeys(workspaceId);
  const auditEvents = db.countAuditLogs(workspaceId);

  return {
    plan: subscription.plan,
    status: subscription.status,
    provider: subscription.provider,
    limits,
    usage: {
      members,
      apiKeys,
      auditEvents,
    },
    remaining: {
      members: Math.max(0, limits.maxMembers - members),
      apiKeys: Math.max(0, limits.maxApiKeys - apiKeys),
    },
  };
}

/**
 * Checks whether a workspace has remaining plan quota to add another resource of the given type.
 *
 * @param {object} db - Database instance returned by `createDatabase`.
 * @param {string} workspaceId - Target workspace UUID.
 * @param {'members'|'apiKeys'|string} resource - Resource type to check against plan limits.
 * @returns {{ allowed: boolean, plan: string, status: string, provider: string, limits: object, usage: object, remaining: object }} Quota check result with full usage summary.
 */
export function checkPlanQuota(db, workspaceId, resource) {
  const summary = getWorkspacePlanUsage(db, workspaceId);
  if (resource === 'members') {
    const allowed = summary.usage.members < summary.limits.maxMembers;
    return { allowed, ...summary };
  }
  if (resource === 'apiKeys') {
    const allowed = summary.usage.apiKeys < summary.limits.maxApiKeys;
    return { allowed, ...summary };
  }
  return { allowed: true, ...summary };
}
