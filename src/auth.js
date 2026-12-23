import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';

const SCRYPT_KEYLEN = 64;
const SCRYPT_COST = 16384;
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELIZATION = 1;

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_DURATION_MS = 15 * 60 * 1000;

export const ROLE_RANK = Object.freeze({
  member: 1,
  admin: 2,
  owner: 3,
});

const INSECURE_PLACEHOLDERS = new Set([
  'changeme',
  'change-me',
  'secret',
  'dev-secret',
  'default',
  'password',
  'djong-secret',
]);

export function resolveRuntimeSecret({ envValue, nodeEnv, name }) {
  const trimmed = typeof envValue === 'string' ? envValue.trim() : '';
  const isProd = nodeEnv === 'production';

  if (trimmed) {
    if (isProd && (trimmed.length < 16 || INSECURE_PLACEHOLDERS.has(trimmed.toLowerCase()))) {
      throw new Error(
        `Refusing to start in production with weak or placeholder ${name}. Provide at least 16 random bytes.`
      );
    }
    return { value: trimmed, ephemeral: false };
  }

  if (isProd) {
    throw new Error(
      `Missing required environment variable ${name} in production mode.`
    );
  }

  return { value: randomBytes(32).toString('hex'), ephemeral: true };
}

export function hashPassword(password) {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Password must be at least 8 characters long.');
  }
  const salt = randomBytes(16).toString('hex');
  const derived = scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELIZATION,
  }).toString('hex');
  return `scrypt$${SCRYPT_COST}$${SCRYPT_BLOCK_SIZE}$${SCRYPT_PARALLELIZATION}$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') {
    return false;
  }
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];

  const derived = scryptSync(password, salt, SCRYPT_KEYLEN, { N, r, p });
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(derived, expected);
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

export function createAuthManager({ secret, tokenTtlSeconds = 60 * 60 * 12 }) {
  const revokedTokens = new Map(); // jti -> expSeconds

  function pruneRevoked(nowSec) {
    for (const [jti, exp] of revokedTokens.entries()) {
      if (exp <= nowSec) {
        revokedTokens.delete(jti);
      }
    }
  }

  function signToken(payload, ttlSeconds = tokenTtlSeconds) {
    const nowSec = Math.floor(Date.now() / 1000);
    const jti = randomUUID();
    const header = { alg: 'HS256', typ: 'JWT' };
    const claims = {
      ...payload,
      jti,
      iat: nowSec,
      exp: nowSec + ttlSeconds,
    };
    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(claims));
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const sig = createHmac('sha256', secret).update(signingInput).digest();
    const encodedSig = base64UrlEncode(sig);
    return {
      token: `${signingInput}.${encodedSig}`,
      claims,
    };
  }

  function verifyToken(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;

    const [encodedHeader, encodedPayload, encodedSig] = parts;
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const expectedSig = createHmac('sha256', secret).update(signingInput).digest();
    const providedSig = base64UrlDecode(encodedSig);

    if (expectedSig.length !== providedSig.length) {
      return null;
    }
    if (!timingSafeEqual(expectedSig, providedSig)) {
      return null;
    }

    let header;
    let claims;
    try {
      header = JSON.parse(base64UrlDecode(encodedHeader).toString('utf8'));
      claims = JSON.parse(base64UrlDecode(encodedPayload).toString('utf8'));
    } catch {
      return null;
    }

    if (header.alg !== 'HS256' || header.typ !== 'JWT') {
      return null;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    pruneRevoked(nowSec);

    if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
      return null;
    }
    if (claims.jti && revokedTokens.has(claims.jti)) {
      return null;
    }

    return claims;
  }

  function revokeToken(jti, expSeconds) {
    if (!jti) return;
    const fallbackExp = Math.floor(Date.now() / 1000) + tokenTtlSeconds;
    revokedTokens.set(jti, typeof expSeconds === 'number' ? expSeconds : fallbackExp);
  }

  function isRevoked(jti) {
    return Boolean(jti && revokedTokens.has(jti));
  }

  return {
    signToken,
    verifyToken,
    revokeToken,
    isRevoked,
  };
}

// RFC 6238 TOTP (Base32 + HMAC-SHA1, 30s time step, 6 digits)
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/=+$/g, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error('Invalid Base32 character in TOTP secret.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret() {
  return base32Encode(randomBytes(20));
}

export function generateTotpCode(secret, { stepSeconds = 30, digits = 6, nowMs = Date.now(), offsetSteps = 0 } = {}) {
  const key = base32Decode(secret);
  const counter = Math.floor(nowMs / 1000 / stepSeconds) + offsetSteps;
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const digest = createHmac('sha1', key).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const code = binary % 10 ** digits;
  return String(code).padStart(digits, '0');
}

export function verifyTotpCode(secret, candidateCode, { window = 1, nowMs = Date.now() } = {}) {
  if (!secret || typeof candidateCode !== 'string') return false;
  const normalized = candidateCode.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return false;

  const candidateBuf = Buffer.from(normalized, 'utf8');
  for (let offset = -window; offset <= window; offset += 1) {
    const expected = generateTotpCode(secret, { nowMs, offsetSteps: offset });
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (candidateBuf.length === expectedBuf.length && timingSafeEqual(candidateBuf, expectedBuf)) {
      return true;
    }
  }
  return false;
}

// Brute-force lockout helpers
export function isAccountLocked(user, nowMs = Date.now()) {
  if (!user || !user.locked_until) return false;
  return Number(user.locked_until) > nowMs;
}

export function recordFailedLogin(db, user, nowMs = Date.now()) {
  const nextAttempts = Number(user.failed_login_attempts || 0) + 1;
  const lockedUntil =
    nextAttempts >= MAX_FAILED_LOGIN_ATTEMPTS ? nowMs + LOCKOUT_DURATION_MS : null;
  db.updateUserLoginSecurity(user.id, {
    failedAttempts: nextAttempts,
    lockedUntil,
  });
  return { failedAttempts: nextAttempts, lockedUntil };
}

export function resetFailedLogins(db, userId) {
  db.updateUserLoginSecurity(userId, { failedAttempts: 0, lockedUntil: null });
}

// RBAC guard
export function hasRole(role, minRole) {
  return (ROLE_RANK[role] || 0) >= (ROLE_RANK[minRole] || Number.MAX_SAFE_INTEGER);
}

export function requireWorkspaceRole(db, workspaceId, userId, minRole = 'member') {
  const membership = db.getMembership(workspaceId, userId);
  if (!membership) {
    return { ok: false, statusCode: 403, error: 'Not a member of this workspace.' };
  }
  if (!hasRole(membership.role, minRole)) {
    return {
      ok: false,
      statusCode: 403,
      error: `Insufficient role. Requires '${minRole}' or higher.`,
    };
  }
  return { ok: true, membership };
}

// API Key generation & hashing
export function hashApiKey(rawKey) {
  return createHash('sha256').update(String(rawKey)).digest('hex');
}

export function generateApiKey() {
  const secretPart = randomBytes(24).toString('hex');
  const rawKey = `dk_live_${secretPart}`;
  const keyPrefix = rawKey.slice(0, 14);
  const keyHash = hashApiKey(rawKey);
  return { rawKey, keyPrefix, keyHash };
}
