import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createSaaSServer } from '../src/server.js';
import { generateTotpCode, hasRole } from '../src/auth.js';
import { getPlanConfig, signWebhookPayload } from '../src/billing.js';

describe('djong-saas-kit integration suite', () => {
  let app;
  let baseUrl;
  const webhookSecret = 'whsec_test_integration_secret_0123456789abcdef';

  let ownerToken;
  let ownerWorkspaceId;
  let memberToken;
  let createdApiKeyRaw;
  let createdApiKeyId;

  async function requestJson(path, { method = 'GET', token = null, headers = {}, body = undefined } = {}) {
    const reqHeaders = { ...headers };
    if (token) reqHeaders.Authorization = `Bearer ${token}`;
    let payload;
    if (body !== undefined) {
      if (typeof body === 'string') {
        payload = body;
      } else {
        reqHeaders['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
    }
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: reqHeaders,
      body: payload,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // Non-JSON response
    }
    return { status: res.status, headers: res.headers, text, json };
  }

  before(async () => {
    app = createSaaSServer({
      dbPath: ':memory:',
      nodeEnv: 'test',
      billingWebhookSecret: webhookSecret,
    });
    const addr = await app.listen(0, '127.0.0.1');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await app.close();
  });

  it('refuses to start in production without strong DJONG_SECRET', () => {
    assert.throws(
      () => createSaaSServer({ dbPath: ':memory:', nodeEnv: 'production', secret: '' }),
      /Missing required environment variable DJONG_SECRET/
    );
    assert.throws(
      () => createSaaSServer({ dbPath: ':memory:', nodeEnv: 'production', secret: 'changeme' }),
      /weak or placeholder DJONG_SECRET/
    );
  });

  it('serves health endpoint and dashboard HTML with security headers and no inline styles', async () => {
    const health = await requestJson('/__djong/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');
    assert.equal(health.json.db, 'ok');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(health.headers.get('content-security-policy'));

    const html = await requestJson('/');
    assert.equal(html.status, 200);
    assert.match(html.text, /Djong SaaS Kit/);
    assert.equal(/style=/i.test(html.text), false, 'Dashboard HTML must not contain inline style attributes');

    const css = await requestJson('/__djong/ui.css');
    assert.equal(css.status, 200);
    const js = await requestJson('/__djong/ui.js');
    assert.equal(js.status, 200);
  });

  it('registers users, authenticates via JWT, supports TOTP 2FA, and revokes tokens on logout', async () => {
    const regOwner = await requestJson('/api/auth/register', {
      method: 'POST',
      body: { name: 'Alice Owner', email: 'alice@example.com', password: 'StrongPassword123!' },
    });
    assert.equal(regOwner.status, 201);
    assert.ok(regOwner.json.token);
    assert.ok(regOwner.json.workspace.id);
    ownerToken = regOwner.json.token;
    ownerWorkspaceId = regOwner.json.workspace.id;

    const me = await requestJson('/api/auth/me', { token: ownerToken });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.email, 'alice@example.com');
    assert.equal(me.json.workspaces.length, 1);
    assert.equal(me.json.workspaces[0].role, 'owner');

    // Register a second user (Bob) and test TOTP + logout revocation
    const regBob = await requestJson('/api/auth/register', {
      method: 'POST',
      body: { name: 'Bob Member', email: 'bob@example.com', password: 'BobPassword123!' },
    });
    assert.equal(regBob.status, 201);
    memberToken = regBob.json.token;

    // Setup and enable TOTP for Bob
    const totpSetup = await requestJson('/api/auth/totp/setup', {
      method: 'POST',
      token: memberToken,
    });
    assert.equal(totpSetup.status, 200);
    assert.ok(totpSetup.json.secret);

    const code = generateTotpCode(totpSetup.json.secret);
    const totpEnable = await requestJson('/api/auth/totp/enable', {
      method: 'POST',
      token: memberToken,
      body: { code },
    });
    assert.equal(totpEnable.status, 200);
    assert.equal(totpEnable.json.totpEnabled, true);

    // Login without TOTP fails
    const loginNoTotp = await requestJson('/api/auth/login', {
      method: 'POST',
      body: { email: 'bob@example.com', password: 'BobPassword123!' },
    });
    assert.equal(loginNoTotp.status, 401);
    assert.equal(loginNoTotp.json.totpRequired, true);

    // Login with valid TOTP succeeds
    const loginWithTotp = await requestJson('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'bob@example.com',
        password: 'BobPassword123!',
        totpCode: generateTotpCode(totpSetup.json.secret),
      },
    });
    assert.equal(loginWithTotp.status, 200);
    const ephemeralToken = loginWithTotp.json.token;

    // Logout revokes token
    const logoutRes = await requestJson('/api/auth/logout', {
      method: 'POST',
      token: ephemeralToken,
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await requestJson('/api/auth/me', { token: ephemeralToken });
    assert.equal(afterLogout.status, 401);
  });

  it('creates workspaces, enforces RBAC roles, and manages hashed API keys', async () => {
    // Owner creates a second workspace
    const wsRes = await requestJson('/api/workspaces', {
      method: 'POST',
      token: ownerToken,
      body: { name: 'Acme Platform', slug: 'acme-platform' },
    });
    assert.equal(wsRes.status, 201);
    ownerWorkspaceId = wsRes.json.workspace.id;

    // Owner adds Bob as 'member'
    const addMember = await requestJson(`/api/workspaces/${ownerWorkspaceId}/members`, {
      method: 'POST',
      token: ownerToken,
      body: { email: 'bob@example.com', role: 'member' },
    });
    assert.equal(addMember.status, 200);
    assert.equal(addMember.json.membership.role, 'member');

    // Bob (member) can list keys, but CANNOT create API keys (requires admin+)
    const listAsMember = await requestJson(`/api/keys?workspaceId=${ownerWorkspaceId}`, {
      token: memberToken,
    });
    assert.equal(listAsMember.status, 200);

    const createAsMember = await requestJson('/api/keys', {
      method: 'POST',
      token: memberToken,
      body: { workspaceId: ownerWorkspaceId, name: 'Unauthorized Key' },
    });
    assert.equal(createAsMember.status, 403);

    // Owner creates an API key
    const createKey = await requestJson('/api/keys', {
      method: 'POST',
      token: ownerToken,
      body: { workspaceId: ownerWorkspaceId, name: 'CI Pipeline Key' },
    });
    assert.equal(createKey.status, 201);
    assert.match(createKey.json.rawKey, /^dk_live_/);
    createdApiKeyRaw = createKey.json.rawKey;
    createdApiKeyId = createKey.json.apiKey.id;

    // Verify API key via X-API-Key header
    const verifyValid = await requestJson('/api/keys/verify', {
      headers: { 'x-api-key': createdApiKeyRaw },
    });
    assert.equal(verifyValid.status, 200);
    assert.equal(verifyValid.json.valid, true);
    assert.equal(verifyValid.json.workspaceId, ownerWorkspaceId);

    const verifyInvalid = await requestJson('/api/keys/verify', {
      headers: { 'x-api-key': 'dk_live_invalid_key_0000' },
    });
    assert.equal(verifyInvalid.status, 401);
  });

  it('verifies billing webhook HMAC signatures, rejects replays, and upgrades plan from free to pro', async () => {
    const beforeBilling = await requestJson(`/api/billing/status?workspaceId=${ownerWorkspaceId}`, {
      token: ownerToken,
    });
    assert.equal(beforeBilling.status, 200);
    assert.equal(beforeBilling.json.plan, 'free');
    assert.equal(beforeBilling.json.limits.maxApiKeys, 2);

    const stripeEvent = {
      id: 'evt_upgrade_pro_001',
      type: 'customer.subscription.updated',
      data: {
        object: {
          id: 'sub_12345',
          customer: 'cus_12345',
          status: 'active',
          metadata: {
            workspace_id: ownerWorkspaceId,
            plan: 'pro',
          },
        },
      },
    };
    const rawBody = JSON.stringify(stripeEvent);

    // Reject invalid signature
    const badSig = await requestJson('/api/billing/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'stripe-signature': 't=1700000000,v1=deadbeef',
      },
      body: rawBody,
    });
    assert.equal(badSig.status, 401);
    assert.equal(badSig.json.code, 'INVALID_SIGNATURE');

    // Accept valid Stripe-style timestamped HMAC-SHA256 signature
    const ts = Math.floor(Date.now() / 1000);
    const validSig = signWebhookPayload(rawBody, webhookSecret, ts);
    const okWebhook = await requestJson('/api/billing/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'stripe-signature': validSig,
      },
      body: rawBody,
    });
    assert.equal(okWebhook.status, 200);
    assert.equal(okWebhook.json.ok, true);
    assert.equal(okWebhook.json.subscription.plan, 'pro');

    // Replay same event ID must be rejected with 409
    const replayWebhook = await requestJson('/api/billing/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'stripe-signature': validSig,
      },
      body: rawBody,
    });
    assert.equal(replayWebhook.status, 409);
    assert.equal(replayWebhook.json.code, 'WEBHOOK_REPLAY');

    // Verify upgraded plan limits
    const afterBilling = await requestJson(`/api/billing/status?workspaceId=${ownerWorkspaceId}`, {
      token: ownerToken,
    });
    assert.equal(afterBilling.status, 200);
    assert.equal(afterBilling.json.plan, 'pro');
    assert.equal(afterBilling.json.limits.maxApiKeys, 25);
  });

  it('records audit logs and serves MCP JSON-RPC 2.0 initialize, tools/list, and tools/call', async () => {
    // Check REST audit logs
    const auditRes = await requestJson(`/api/audit?workspaceId=${ownerWorkspaceId}&limit=20`, {
      token: ownerToken,
    });
    assert.equal(auditRes.status, 200);
    const actions = auditRes.json.logs.map((l) => l.action);
    assert.ok(actions.includes('workspace.created'));
    assert.ok(actions.includes('api_key.created'));
    assert.ok(actions.includes('billing.subscription_updated'));

    // MCP: initialize
    const initRes = await requestJson('/__djong/mcp', {
      method: 'POST',
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.json.result.serverInfo.name, 'djong-saas-kit');

    // MCP: tools/list
    const listRes = await requestJson('/__djong/mcp', {
      method: 'POST',
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    });
    assert.equal(listRes.status, 200);
    const toolNames = listRes.json.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, ['workspace_stats', 'audit_log_query', 'plan_check']);

    // MCP: tools/call -> workspace_stats
    const statsRes = await requestJson('/__djong/mcp', {
      method: 'POST',
      body: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'workspace_stats', arguments: { workspaceId: ownerWorkspaceId } },
      },
    });
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.json.result.structuredContent.plan, 'pro');
    assert.equal(statsRes.json.result.structuredContent.counts.members, 2);
    assert.equal(statsRes.json.result.structuredContent.counts.apiKeys, 1);

    // MCP: tools/call -> audit_log_query
    const mcpAuditRes = await requestJson('/__djong/mcp', {
      method: 'POST',
      body: {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'audit_log_query',
          arguments: { workspaceId: ownerWorkspaceId, action: 'api_key.created' },
        },
      },
    });
    assert.equal(mcpAuditRes.status, 200);
    assert.equal(mcpAuditRes.json.result.structuredContent.count, 1);

    // MCP: tools/call -> plan_check
    const planRes = await requestJson('/__djong/mcp', {
      method: 'POST',
      body: {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'plan_check',
          arguments: { workspaceId: ownerWorkspaceId, resource: 'apiKeys' },
        },
      },
    });
    assert.equal(planRes.status, 200);
    assert.equal(planRes.json.result.structuredContent.allowed, true);
    assert.equal(planRes.json.result.structuredContent.remaining.apiKeys, 24);

    // Revoke key and verify it no longer authenticates
    const delKey = await requestJson(
      `/api/keys/${createdApiKeyId}?workspaceId=${ownerWorkspaceId}`,
      { method: 'DELETE', token: ownerToken }
    );
    assert.equal(delKey.status, 200);
    const verifyAfterRevoke = await requestJson('/api/keys/verify', {
      headers: { 'x-api-key': createdApiKeyRaw },
    });
    assert.equal(verifyAfterRevoke.status, 401);
  });

  it('7. Hardening: resists prototype lookup in plan/role helpers and enforces timing-safe MCP bearer auth', async () => {
    assert.equal(getPlanConfig('constructor').name, 'Free');
    assert.equal(getPlanConfig('__proto__').name, 'Free');
    assert.equal(hasRole('constructor', 'member'), false);
    assert.equal(hasRole('owner', 'constructor'), false);

    // Malformed percent-encoding in route param returns 400 (not 500)
    const badParam = await requestJson('/api/workspaces/%E0%A4%A/members', {
      method: 'POST',
      token: ownerToken,
      body: { email: 'x@example.com', role: 'member' },
    });
    assert.equal(badParam.status, 400);

    // Timing-safe MCP bearer token enforcement
    const secured = createSaaSServer({
      nodeEnv: 'test',
      dbPath: ':memory:',
      secret: 'test-jwt-secret-0123456789abcdef',
      billingWebhookSecret: webhookSecret,
      mcpAuthToken: 'mcp-secret-token-value',
    });
    const addr = await secured.listen(0, '127.0.0.1');
    try {
      const mcpUrl = `http://${addr.host}:${addr.port}/__djong/mcp`;
      const badRes = await fetch(mcpUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong-token' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      assert.equal(badRes.status, 401);

      const okRes = await fetch(mcpUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer mcp-secret-token-value' },
        body: '{"jsonrpc":"2.0","id":2,"method":"ping","__proto__":{"polluted":true}}',
      });
      assert.equal(okRes.status, 200);
      assert.equal(({}).polluted, undefined);
    } finally {
      await secured.close();
    }
  });
});
