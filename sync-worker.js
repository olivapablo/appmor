/**
 * Appmor Sync Worker — Etapa 5
 * Worker independiente: appmor-sync.<subdominio>.workers.dev
 *
 * Bindings requeridos (sync-wrangler.toml):
 *   D1: DB (base de datos appmor-sync-staging)
 *   Rate Limiting nativo:
 *     AUTH_LOGIN_RATE_LIMITER   (5 req / 60s)
 *     AUTH_REFRESH_RATE_LIMITER (20 req / 60s)
 *   Secret (wrangler secret put):
 *     BOOTSTRAP_SECRET      — secreto temporal de un solo uso para inicializar la cuenta
 *     JWT_SECRET            — secreto para firmar access tokens (256-bit aleatorio)
 *
 * CORS: sólo permite el origen de GitHub Pages configurado en ALLOWED_ORIGIN.
 *
 * Endpoints:
 *   POST   /auth/bootstrap
 *   POST   /auth/login
 *   POST   /auth/refresh
 *   POST   /auth/logout
 *   GET    /auth/sessions
 *   DELETE /auth/sessions/:sessionId
 *   GET    /sync/state
 *   POST   /sync/push
 *   POST   /sync/migrate
 *   GET    /sync/backups
 *   POST   /sync/backups/restore
 *   POST   /shifts/archive-and-reset
 */

export default {
  async fetch(request, env) {
    // ── CORS ────────────────────────────────────────────────────────────────
    const ALLOWED_ORIGIN = env.ALLOWED_ORIGIN || 'https://olivapablo.github.io';
    const origin = request.headers.get('Origin') || '';
    const corsHeaders = {
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Bootstrap-Secret, X-Device-Label',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin',
    };
    if (origin === ALLOWED_ORIGIN) {
      corsHeaders['Access-Control-Allow-Origin'] = ALLOWED_ORIGIN;
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });

    const err = (msg, status = 400) => json({ error: msg }, status);

    // ── ROUTER ───────────────────────────────────────────────────────────────
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, '') || '/';
    const method = request.method;

    try {
      // ── /auth/nonce ────────────────────────────────────────────────────────
      if (path === '/auth/nonce' && method === 'POST') {
        return await handleAuthNonce(request, env, json, err);
      }
      // ── /auth/bootstrap ────────────────────────────────────────────────────
      if (path === '/auth/bootstrap' && method === 'POST') {
        return await handleBootstrap(request, env, json, err);
      }
      // ── /auth/login ────────────────────────────────────────────────────────
      if (path === '/auth/login' && method === 'POST') {
        return await handleLogin(request, env, json, err);
      }
      // ── /auth/refresh ──────────────────────────────────────────────────────
      if (path === '/auth/refresh' && method === 'POST') {
        return await handleRefresh(request, env, json, err);
      }
      // ── /auth/logout ───────────────────────────────────────────────────────
      if (path === '/auth/logout' && method === 'POST') {
        return await requireAuth(request, env, json, err, handleLogout);
      }
      // ── /auth/sessions ─────────────────────────────────────────────────────
      if (path === '/auth/sessions' && method === 'GET') {
        return await requireAuth(request, env, json, err, handleGetSessions);
      }
      // ── /auth/sessions/:id ─────────────────────────────────────────────────
      const sessionMatch = path.match(/^\/auth\/sessions\/([a-z0-9-]+)$/);
      if (sessionMatch && method === 'DELETE') {
        return await requireAuth(request, env, json, err, (req, e, j, er, ctx) =>
          handleRevokeSession(req, e, j, er, ctx, sessionMatch[1])
        );
      }
      // ── /sync/state ────────────────────────────────────────────────────────
      if (path === '/sync/state' && method === 'GET') {
        return await requireAuth(request, env, json, err, handleSyncState);
      }
      // ── /sync/push ─────────────────────────────────────────────────────────
      if (path === '/sync/push' && method === 'POST') {
        return await requireAuth(request, env, json, err, handleSyncPush);
      }
      // ── /sync/migrate ──────────────────────────────────────────────────────
      if (path === '/sync/migrate' && method === 'POST') {
        return await requireAuth(request, env, json, err, handleMigrate);
      }
      // ── /sync/backups ──────────────────────────────────────────────────────
      if (path === '/sync/backups' && method === 'GET') {
        return await requireAuth(request, env, json, err, handleGetBackups);
      }
      // ── /sync/backups/restore ──────────────────────────────────────────────
      if (path === '/sync/backups/restore' && method === 'POST') {
        return await requireAuth(request, env, json, err, handleRestoreBackup);
      }
      // ── /shifts/archive-and-reset ──────────────────────────────────────────
      if (path === '/shifts/archive-and-reset' && method === 'POST') {
        return await requireAuth(request, env, json, err, handleArchiveAndReset);
      }

      return err('Not found', 404);
    } catch (e) {
      console.error('Unhandled error:', e);
      return err('Internal server error', 500);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runScheduledCleanup(env, Date.now()));
  },
};

/**
 * Política de retención ejecutada por Cron Trigger (04:00 UTC):
 * - sessions: purga revocadas o expiradas con > 30 días de antigüedad.
 * - processed_ops: purga operaciones de deduplicación con > 90 días Y anteriores
 *   al último uso de cualquier sesión activa de la cuenta (evita re-ejecución
 *   por expiración de idempotencia mientras exista un dispositivo activo).
 * - tombstones: purga solo si deleted_at > 90 días Y server_seq <= MIN(last_pulled_seq)
 *   de todas las sesiones activas de la cuenta (protege dispositivos atrasados).
 * - backups: conserva siempre los últimos 20 respaldos por cuenta (y < 180 días).
 */
export async function runScheduledCleanup(env, nowMs = Date.now()) {
  const nowIso = new Date(nowMs).toISOString();
  const cutoff30d = new Date(nowMs - 30 * 24 * 3600 * 1000).toISOString();
  const cutoff90d = new Date(nowMs - 90 * 24 * 3600 * 1000).toISOString();
  const cutoff180d = new Date(nowMs - 180 * 24 * 3600 * 1000).toISOString();

  await env.DB.prepare(
    'DELETE FROM sessions WHERE (revoked_at IS NOT NULL AND revoked_at < ?) OR expires_at < ?'
  ).bind(cutoff30d, cutoff30d).run();

  await env.DB.prepare(
    'DELETE FROM auth_nonces WHERE expires_at < ?'
  ).bind(nowIso).run();

  const { results: accounts } = await env.DB.prepare('SELECT id FROM accounts').all();
  for (const acc of (accounts || [])) {
    const minRow = await env.DB.prepare(
      `SELECT MIN(last_pulled_seq) as min_seq,
              MIN(COALESCE(last_used_at, created_at)) as min_seen_at,
              COUNT(*) as active_cnt
       FROM sessions WHERE account_id = ? AND revoked_at IS NULL AND expires_at > ?`
    ).bind(acc.id, nowIso).first();

    if (minRow && minRow.active_cnt > 0) {
      if (minRow.min_seq !== null) {
        await env.DB.prepare(
          'DELETE FROM tombstones WHERE account_id = ? AND deleted_at < ? AND server_seq <= ?'
        ).bind(acc.id, cutoff90d, minRow.min_seq).run();
      }
      if (minRow.min_seen_at) {
        const safeOpCutoff = minRow.min_seen_at < cutoff90d ? minRow.min_seen_at : cutoff90d;
        await env.DB.prepare(
          'DELETE FROM processed_ops WHERE account_id = ? AND processed_at < ?'
        ).bind(acc.id, safeOpCutoff).run();
      }
    } else {
      await env.DB.prepare(
        'DELETE FROM processed_ops WHERE account_id = ? AND processed_at < ?'
      ).bind(acc.id, cutoff90d).run();
    }

    // Conservar los últimos 20 respaldos por cuenta y todos los < 180 días
    await env.DB.prepare(
      `DELETE FROM backups WHERE account_id = ? AND created_at < ?
       AND id NOT IN (SELECT id FROM backups WHERE account_id = ? ORDER BY created_at DESC LIMIT 20)`
    ).bind(acc.id, cutoff180d, acc.id).run();
  }
  return { ok: true, nowIso };
}

// ══════════════════════════════════════════════════════════════════════════════
// HELPERS CRIPTOGRÁFICOS
// ══════════════════════════════════════════════════════════════════════════════

/** Genera token opaco de 256 bits como hex */
async function randomToken() {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
}

/** SHA-256 de un string, resultado hex */
async function sha256hex(str) {
  const enc = new TextEncoder().encode(str);
  const buf = await crypto.subtle.digest('SHA-256', enc);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/** Comparación de strings en tiempo constante */
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) {
    // igual duración, resultado siempre falso
    let diff = 0;
    for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ (eb[i % eb.length] || 0);
    return false;
  }
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

function base64UrlToUint8(b64u) {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function decodeBase64UrlJson(b64u) {
  const bytes = base64UrlToUint8(b64u);
  return JSON.parse(new TextDecoder().decode(bytes));
}

// Caché en memoria para JWKS de Google (Workers Free friendly, respeta max-age)
let cachedGoogleJwks = { keys: null, expiresAt: 0 };

async function getGoogleJwks(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedGoogleJwks.keys && now < cachedGoogleJwks.expiresAt) {
    return cachedGoogleJwks.keys;
  }
  const resp = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if (!resp.ok) throw new Error('Unable to fetch Google JWKS');
  const data = await resp.json();
  if (!data || !Array.isArray(data.keys)) throw new Error('Invalid Google JWKS');

  const cc = resp.headers.get('Cache-Control') || '';
  const m = cc.match(/max-age=(\d+)/i);
  const ttlMs = m ? Math.min(parseInt(m[1], 10) * 1000, 3600_000) : 300_000;
  cachedGoogleJwks = { keys: data.keys, expiresAt: now + ttlMs };
  return data.keys;
}

/**
 * Valida criptográficamente un Google ID Token con JWKS (RS256):
 * - Firma RSASSA-PKCS1-v1_5 SHA-256 contra JWKS de Google
 * - aud === env.GOOGLE_CLIENT_ID
 * - iss === https://accounts.google.com | accounts.google.com
 * - exp e iat válidos
 * - email_verified === true y sub presente
 * - nonce válido, no expirado y de un solo uso en auth_nonces
 */
async function verifyGoogleIdToken(env, idToken) {
  if (!env.GOOGLE_CLIENT_ID || typeof env.GOOGLE_CLIENT_ID !== 'string') {
    throw Object.assign(new Error('GOOGLE_CLIENT_ID not configured'), { status: 500 });
  }
  if (!idToken || typeof idToken !== 'string') {
    throw Object.assign(new Error('Google ID token required'), { status: 401 });
  }

  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw Object.assign(new Error('Malformed Google ID token'), { status: 401 });
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header, payload;
  try {
    header = decodeBase64UrlJson(headerB64);
    payload = decodeBase64UrlJson(payloadB64);
  } catch {
    throw Object.assign(new Error('Invalid Google ID token encoding'), { status: 401 });
  }

  if (header.alg !== 'RS256' || !header.kid) {
    throw Object.assign(new Error('Unsupported Google ID token algorithm'), { status: 401 });
  }

  let keys = await getGoogleJwks(false);
  let jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) {
    keys = await getGoogleJwks(true);
    jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
  }
  if (!jwk) {
    throw Object.assign(new Error('Google signing key not found'), { status: 401 });
  }

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const sigBytes = base64UrlToUint8(sigB64);
  const signedBytes = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sigValid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sigBytes, signedBytes);
  if (!sigValid) {
    throw Object.assign(new Error('Invalid Google ID token signature'), { status: 401 });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== env.GOOGLE_CLIENT_ID) {
    throw Object.assign(new Error('Invalid Google ID token audience'), { status: 401 });
  }
  if (payload.iss !== 'https://accounts.google.com' && payload.iss !== 'accounts.google.com') {
    throw Object.assign(new Error('Invalid Google ID token issuer'), { status: 401 });
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw Object.assign(new Error('Expired Google ID token'), { status: 401 });
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 60) {
    throw Object.assign(new Error('Invalid Google ID token iat'), { status: 401 });
  }
  if (payload.email_verified !== true) {
    throw Object.assign(new Error('Google email not verified'), { status: 403 });
  }
  if (!payload.sub || typeof payload.sub !== 'string') {
    throw Object.assign(new Error('Missing Google sub'), { status: 401 });
  }
  if (!payload.nonce || typeof payload.nonce !== 'string') {
    throw Object.assign(new Error('Missing Google ID token nonce'), { status: 401 });
  }

  // Consumir nonce de un solo uso de forma atómica en D1 (anti-replay)
  const nonceRow = await env.DB.prepare(
    'UPDATE auth_nonces SET used_at = ? WHERE nonce = ? AND used_at IS NULL AND expires_at > ? RETURNING nonce'
  ).bind(new Date().toISOString(), payload.nonce, new Date().toISOString()).first();

  if (!nonceRow) {
    throw Object.assign(new Error('Invalid, expired or replayed nonce'), { status: 401 });
  }

  return payload;
}

/** Convierte Uint8Array a base64url sin usar btoa (safe para Unicode/Workers) */
function toBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

/** Serializa un objeto a base64url (UTF-8 safe) */
function objToBase64Url(obj) {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

/** Access token: JWT-like firmado con HMAC-SHA256 (stateless, 30min) */
async function signAccessToken(payload, secret) {
  const header = objToBase64Url({ alg: 'HS256', typ: 'JWT' });
  const body   = objToBase64Url(payload);
  const data   = `${header}.${body}`;
  const keyMat = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig    = await crypto.subtle.sign('HMAC', keyMat, new TextEncoder().encode(data));
  const sigB64 = toBase64Url(new Uint8Array(sig));
  return `${data}.${sigB64}`;
}

async function verifyAccessToken(token, secret) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const data = `${header}.${body}`;
    const keyMat = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
    );
    const sigBuf = Uint8Array.from(atob(sig.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const valid = await crypto.subtle.verify('HMAC', keyMat, sigBuf, new TextEncoder().encode(data));
    if (!valid) return null;
    const payload = JSON.parse(atob(body));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// RATE LIMITER (Bindings Nativos [[ratelimits]] — Fail-Closed)
// ══════════════════════════════════════════════════════════════════════════════
// NOTA ARQUITECTÓNICA:
//   - El Rate Limiting nativo de Cloudflare Workers es aproximado por ubicación
//     edge (PoP); no es global ni estrictamente atómico entre múltiples PoPs.
//   - No depende de KV. Si el binding correspondiente no está configurado en
//     producción, falla CERRADO (503 Rate limiter not configured).

async function checkRateLimit(env, bindingName, scopeKey) {
  const limiter = env && env[bindingName];
  if (!limiter || typeof limiter.limit !== 'function') {
    return { allowed: false, misconfigured: true };
  }
  const { success } = await limiter.limit({ key: scopeKey });
  return { allowed: !!success, misconfigured: false };
}

function getClientIP(request) {
  return request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For')?.split(',')[0].trim() || 'unknown';
}

function getJwtSecret(env) {
  if (!env.JWT_SECRET || typeof env.JWT_SECRET !== 'string' || env.JWT_SECRET.trim() === '') {
    return null;
  }
  return env.JWT_SECRET;
}

// ══════════════════════════════════════════════════════════════════════════════
// AUTH MIDDLEWARE
// ══════════════════════════════════════════════════════════════════════════════

async function requireAuth(request, env, json, err, handler) {
  const jwtSecret = getJwtSecret(env);
  if (!jwtSecret) return err('Server authentication misconfigured', 500);

  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return err('Unauthorized', 401);

  const payload = await verifyAccessToken(token, jwtSecret);
  if (!payload || !payload.sub || !payload.sid) return err('Unauthorized', 401);

  // Verificar que la sesión exista y no haya sido revocada ni expirada en D1
  const session = await env.DB.prepare(
    'SELECT revoked_at, expires_at FROM sessions WHERE id = ? AND account_id = ?'
  ).bind(payload.sid, payload.sub).first();

  if (!session || session.revoked_at || new Date(session.expires_at) < new Date()) {
    return err('Session revoked or expired', 401);
  }

  const ctx = {
    accountId: payload.sub,
    sessionId: payload.sid,
    deviceLabel: payload.dev,
  };
  return await handler(request, env, json, err, ctx);
}

// ══════════════════════════════════════════════════════════════════════════════
// HANDLERS
// ══════════════════════════════════════════════════════════════════════════════

async function verifyTurnstile(env, turnstileToken, ip) {
  if (!env.TURNSTILE_SECRET_KEY) return { ok: false, status: 500, error: 'Turnstile not configured on server' };
  if (!turnstileToken || typeof turnstileToken !== 'string') {
    return { ok: false, status: 403, error: 'Turnstile token required' };
  }
  const expectedHostname = env.TURNSTILE_HOSTNAME || 'olivapablo.github.io';
  const tsParams = new URLSearchParams({
    secret: env.TURNSTILE_SECRET_KEY,
    response: turnstileToken,
    remoteip: ip,
  });
  const cfResp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tsParams.toString(),
  });
  if (!cfResp.ok) return { ok: false, status: 403, error: 'Turnstile verification failed' };
  const cfData = await cfResp.json();
  if (!cfData.success || cfData.hostname !== expectedHostname) {
    return { ok: false, status: 403, error: 'Turnstile validation failed' };
  }
  return { ok: true };
}

/** POST /auth/nonce — emite nonce criptográfico de un solo uso (TTL 5 min) */
async function handleAuthNonce(request, env, json, err) {
  const ip = getClientIP(request);
  const rl = await checkRateLimit(env, 'AUTH_REFRESH_RATE_LIMITER', `nonce:${ip}`);
  if (rl.misconfigured) return err('Rate limiter not configured', 503);
  if (!rl.allowed) return err('Too many nonce requests. Try again in 1 minute.', 429);

  const nonce = await randomToken();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
  await env.DB.prepare(
    'INSERT INTO auth_nonces (nonce, expires_at, used_at) VALUES (?,?,NULL)'
  ).bind(nonce, expiresAt).run();

  return json({ nonce, expiresAt });
}

/** POST /auth/bootstrap — inicializa la única cuenta propietaria con Google sub */
async function handleBootstrap(request, env, json, err) {
  const bootstrapSecret = env.BOOTSTRAP_SECRET;
  if (!bootstrapSecret) return err('Bootstrap not configured', 403);

  const providedSecret = request.headers.get('X-Bootstrap-Secret') || '';
  if (!timingSafeEqual(providedSecret, bootstrapSecret)) return err('Forbidden', 403);

  // Verificar que no exista ya una cuenta (singleton_lock)
  const existing = await env.DB.prepare('SELECT COUNT(*) as c FROM accounts').first();
  if (existing && existing.c > 0) return err('Account already initialized', 403);

  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }

  const ip = getClientIP(request);
  const tsCheck = await verifyTurnstile(env, body.turnstileToken, ip);
  if (!tsCheck.ok) return err(tsCheck.error, tsCheck.status);

  let claims;
  try {
    claims = await verifyGoogleIdToken(env, body.idToken);
  } catch (e) {
    return err(e.message, e.status || 401);
  }

  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      'INSERT INTO accounts (id, google_sub, email, name, singleton_lock, created_at) VALUES (?,?,?,?,1,?)'
    ).bind(id, claims.sub, claims.email || '', claims.name || '', new Date().toISOString()).run();
  } catch (e) {
    if (String(e.message || e).includes('UNIQUE') || String(e.message || e).includes('constraint')) {
      return err('Account already initialized', 403);
    }
    throw e;
  }

  return json({
    ok: true,
    googleSub: claims.sub,
    email: claims.email || '',
    message: 'Account initialized. Remove BOOTSTRAP_SECRET from Worker secrets.',
  });
}

/** POST /auth/login — autentica la única cuenta propietaria vía Google ID token + Turnstile */
async function handleLogin(request, env, json, err) {
  const jwtSecret = getJwtSecret(env);
  if (!jwtSecret) return err('Server authentication misconfigured', 500);
  if (!env.GOOGLE_CLIENT_ID) return err('GOOGLE_CLIENT_ID not configured', 500);

  const ip = getClientIP(request);
  const rl = await checkRateLimit(env, 'AUTH_LOGIN_RATE_LIMITER', `login:${ip}`);
  if (rl.misconfigured) return err('Rate limiter not configured', 503);
  if (!rl.allowed) return err('Too many login attempts. Try again in 1 minute.', 429);

  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }
  const { idToken, deviceLabel = 'Dispositivo', turnstileToken } = body;

  const tsCheck = await verifyTurnstile(env, turnstileToken, ip);
  if (!tsCheck.ok) return err(tsCheck.error, tsCheck.status);

  let claims;
  try {
    claims = await verifyGoogleIdToken(env, idToken);
  } catch (e) {
    return err(e.message, e.status || 401);
  }

  const account = await env.DB.prepare(
    'SELECT * FROM accounts WHERE google_sub = ?'
  ).bind(claims.sub).first();
  if (!account) {
    return err('Unauthorized Google account', 403);
  }

  // Crear sesión Appmor con sessionId único y coincidente entre JWT sid y sessions.id
  const sessionId = crypto.randomUUID();
  const accessToken = await signAccessToken(
    {
      sub: account.id,
      sid: sessionId,
      dev: deviceLabel,
      exp: Math.floor(Date.now() / 1000) + 1800, // 30 min
    },
    jwtSecret
  );

  const refreshTokenRaw = await randomToken();
  const refreshTokenHash = await sha256hex(refreshTokenRaw);
  const familyId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();

  await env.DB.prepare(
    `INSERT INTO sessions (id, account_id, refresh_token_hash, token_family_id, generation, device_label, expires_at, created_at)
     VALUES (?,?,?,?,1,?,?,?)`
  ).bind(sessionId, account.id, refreshTokenHash, familyId, deviceLabel, expiresAt, new Date().toISOString()).run();

  return json({
    accessToken,
    refreshToken: refreshTokenRaw,
    sessionId,
    expiresAt,
    email: account.email || claims.email || '',
    name: account.name || claims.name || '',
  });
}

/** POST /auth/refresh */
async function handleRefresh(request, env, json, err) {
  const jwtSecret = getJwtSecret(env);
  if (!jwtSecret) return err('Server authentication misconfigured', 500);

  const ip = getClientIP(request);
  const rl = await checkRateLimit(env, 'AUTH_REFRESH_RATE_LIMITER', `refresh:${ip}`);
  if (rl.misconfigured) return err('Rate limiter not configured', 503);
  if (!rl.allowed) return err('Too many refresh attempts. Try again in 1 minute.', 429);

  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }
  const { refreshToken } = body;
  if (!refreshToken) return err('refreshToken required');

  const tokenHash = await sha256hex(refreshToken);
  const session = await env.DB.prepare(
    'SELECT * FROM sessions WHERE refresh_token_hash = ?'
  ).bind(tokenHash).first();

  if (!session) return err('Invalid or expired token', 401);
  if (session.revoked_at) {
    // Token ya usado — posible robo: revocar familia completa
    await env.DB.prepare(
      'UPDATE sessions SET revoked_at = ? WHERE token_family_id = ? AND revoked_at IS NULL'
    ).bind(new Date().toISOString(), session.token_family_id).run();
    await env.DB.prepare(
      'INSERT INTO security_events (id, account_id, event_type, detail, created_at) VALUES (?,?,?,?,?)'
    ).bind(crypto.randomUUID(), session.account_id, 'REFRESH_TOKEN_REUSE',
      JSON.stringify({ familyId: session.token_family_id, sessionId: session.id }),
      new Date().toISOString()
    ).run();
    return err('Security alert: token reuse detected. All sessions revoked. Please log in again.', 401);
  }
  if (new Date(session.expires_at) < new Date()) {
    return err('Refresh token expired', 401);
  }

  // Rotar: invalidar el token actual y emitir nuevo par
  const newRefreshTokenRaw = await randomToken();
  const newRefreshTokenHash = await sha256hex(newRefreshTokenRaw);
  const newExpiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();

  await env.DB.prepare(
    `UPDATE sessions SET refresh_token_hash = ?, generation = generation + 1, expires_at = ?, last_used_at = ?
     WHERE id = ?`
  ).bind(newRefreshTokenHash, newExpiresAt, new Date().toISOString(), session.id).run();

  const account = await env.DB.prepare('SELECT id FROM accounts WHERE id = ?').bind(session.account_id).first();
  if (!account) return err('Account not found', 401);
  const newAccessToken = await signAccessToken(
    {
      sub: account.id,
      sid: session.id,
      dev: session.device_label,
      exp: Math.floor(Date.now() / 1000) + 1800,
    },
    jwtSecret
  );

  return json({ accessToken: newAccessToken, refreshToken: newRefreshTokenRaw, expiresAt: newExpiresAt });
}

/** POST /auth/logout */
async function handleLogout(request, env, json, err, ctx) {
  await env.DB.prepare(
    'UPDATE sessions SET revoked_at = ? WHERE id = ?'
  ).bind(new Date().toISOString(), ctx.sessionId).run();
  return json({ ok: true });
}

/** GET /auth/sessions */
async function handleGetSessions(request, env, json, err, ctx) {
  const { results } = await env.DB.prepare(
    `SELECT id, device_label, created_at, last_used_at, expires_at,
            CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END as revoked
     FROM sessions WHERE account_id = ? ORDER BY created_at DESC LIMIT 20`
  ).bind(ctx.accountId).all();
  return json({ sessions: results, currentSessionId: ctx.sessionId });
}

/** DELETE /auth/sessions/:sessionId */
async function handleRevokeSession(request, env, json, err, ctx, targetSessionId) {
  const session = await env.DB.prepare(
    'SELECT * FROM sessions WHERE id = ? AND account_id = ?'
  ).bind(targetSessionId, ctx.accountId).first();
  if (!session) return err('Session not found', 404);
  await env.DB.prepare(
    'UPDATE sessions SET revoked_at = ? WHERE id = ?'
  ).bind(new Date().toISOString(), targetSessionId).run();
  return json({ ok: true });
}

// ══════════════════════════════════════════════════════════════════════════════
// SYNC HANDLERS (Bloque B: atomicidad, conflictos por campo, incremental, backups)
// ══════════════════════════════════════════════════════════════════════════════

/** GET /sync/state?since_seq=N */
async function handleSyncState(request, env, json, err, ctx) {
  const url = new URL(request.url);
  const parsedSeq = parseInt(url.searchParams.get('since_seq') || '0', 10);
  const sinceSeq = Number.isFinite(parsedSeq) && parsedSeq >= 0 ? parsedSeq : 0;

  // Empleados modificados desde sinceSeq
  const { results: employees } = await env.DB.prepare(
    'SELECT * FROM employees WHERE account_id = ? AND server_seq > ? ORDER BY server_seq ASC'
  ).bind(ctx.accountId, sinceSeq).all();

  // Turno activo
  const shift = await env.DB.prepare(
    'SELECT * FROM shifts WHERE account_id = ? AND is_active = 1'
  ).bind(ctx.accountId).first();

  let activeShiftPayload = null;
  if (shift) {
    const se = await env.DB.prepare(
      'SELECT * FROM shift_employees WHERE shift_id = ? AND server_seq > ? ORDER BY server_seq ASC'
    ).bind(shift.id, sinceSeq).all();

    const ev = await env.DB.prepare(
      'SELECT * FROM shift_events WHERE shift_id = ? AND server_seq > ? ORDER BY server_seq ASC'
    ).bind(shift.id, sinceSeq).all();

    const inc = await env.DB.prepare(
      'SELECT * FROM incidents WHERE shift_id = ? AND server_seq > ? ORDER BY server_seq ASC'
    ).bind(shift.id, sinceSeq).all();

    const shiftChanged = shift.server_seq > sinceSeq ||
      se.results.length > 0 || ev.results.length > 0 || inc.results.length > 0 || sinceSeq === 0;

    if (shiftChanged) {
      activeShiftPayload = {
        ...deserializeShift(shift),
        employees: se.results.map(deserializeShiftEmployee),
        events: ev.results.map(deserializeEvent),
        incidents: inc.results.map(deserializeIncident),
      };
    }
  }

  // Historial (últimas 100 entradas modificadas desde sinceSeq)
  const { results: historial } = await env.DB.prepare(
    'SELECT * FROM historial WHERE account_id = ? AND server_seq > ? ORDER BY server_seq DESC LIMIT 100'
  ).bind(ctx.accountId, sinceSeq).all();

  // Config incremental
  const config = await env.DB.prepare(
    'SELECT * FROM config WHERE account_id = ? AND server_seq > ?'
  ).bind(ctx.accountId, sinceSeq).first();

  // Tombstones desde sinceSeq
  const { results: tombstones } = await env.DB.prepare(
    'SELECT * FROM tombstones WHERE account_id = ? AND server_seq > ? ORDER BY server_seq ASC'
  ).bind(ctx.accountId, sinceSeq).all();

  // Seq máximo actual
  const seqRow = await env.DB.prepare(
    'SELECT server_seq FROM sync_sequence WHERE account_id = ?'
  ).bind(ctx.accountId).first();
  const currentSeq = seqRow?.server_seq || 0;

  // Registrar el cursor sincronizado por este dispositivo para proteger tombstones
  if (ctx.sessionId) {
    await env.DB.prepare(
      'UPDATE sessions SET last_pulled_seq = MAX(last_pulled_seq, ?), last_used_at = ? WHERE id = ? AND account_id = ?'
    ).bind(currentSeq, new Date().toISOString(), ctx.sessionId, ctx.accountId).run();
  }

  const retainedCutoff = new Date(Date.now() - 90 * 24 * 3600 * 1000).toISOString();

  return json({
    serverSeq: currentSeq,
    oldestRetainedOpAt: retainedCutoff,
    activeShiftId: shift ? shift.id : null,
    employees: employees.map(deserializeEmployee),
    activeShift: activeShiftPayload,
    historial: historial.map(deserializeHistorial),
    config: config ? deserializeConfig(config) : null,
    tombstones,
  });
}

/** POST /sync/push — aplica operaciones idempotentes de forma atómica con DB.batch() */
async function handleSyncPush(request, env, json, err, ctx) {
  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }

  const { operations = [], dryRun = false } = body;
  if (!Array.isArray(operations)) return err('operations must be an array');
  if (operations.length > 500) return err('Too many operations per push (max 500)');

  const results = [];
  let appliedCount = 0;

  for (const op of operations) {
    if (!op || !op.op_id || !op.type || !op.data) {
      results.push({ op_id: op?.op_id || null, status: 'error', error: 'Missing op_id, type or data' });
      continue;
    }

    // Idempotencia: si ya fue procesada, devolver confirmación anterior sin re-ejecutar
    const dup = await env.DB.prepare(
      'SELECT op_id, result_json FROM processed_ops WHERE op_id = ? AND account_id = ?'
    ).bind(op.op_id, ctx.accountId).first();
    if (dup) {
      let prev = {};
      try { prev = JSON.parse(dup.result_json || '{}'); } catch {}
      results.push({ op_id: op.op_id, status: 'duplicate', ...prev });
      continue;
    }

    if (dryRun) {
      results.push({ op_id: op.op_id, status: 'ok', simulated: true });
      continue;
    }

    try {
      const { statements, meta } = await buildOperationBatch(env, ctx.accountId, op);
      const now = new Date().toISOString();
      const resultPayload = JSON.stringify(meta || {});

      const batchStmts = [
        env.DB.prepare('INSERT OR IGNORE INTO sync_sequence (account_id, server_seq) VALUES (?, 0)').bind(ctx.accountId),
        env.DB.prepare('UPDATE sync_sequence SET server_seq = server_seq + 1 WHERE account_id = ? RETURNING server_seq').bind(ctx.accountId),
        ...statements,
        env.DB.prepare('INSERT INTO processed_ops (op_id, account_id, result_json, processed_at) VALUES (?,?,?,?)')
          .bind(op.op_id, ctx.accountId, resultPayload, now),
      ];

      const batchRes = await env.DB.batch(batchStmts);
      const committedSeq = batchRes?.[1]?.results?.[0]?.server_seq;
      appliedCount++;
      results.push({
        op_id: op.op_id,
        status: 'ok',
        server_seq: committedSeq,
        ...meta,
      });
    } catch (e) {
      results.push({
        op_id: op.op_id,
        status: 'error',
        error: e.message,
        ...(e.code ? { code: e.code } : {}),
        ...(e.archivedShiftId ? { archivedShiftId: e.archivedShiftId } : {}),
      });
    }
  }

  const seqRow = await env.DB.prepare(
    'SELECT server_seq FROM sync_sequence WHERE account_id = ?'
  ).bind(ctx.accountId).first();

  return json({
    ok: true,
    appliedCount,
    serverSeq: seqRow?.server_seq || 0,
    results,
  });
}

const SEQ_SUBQUERY = '(SELECT server_seq FROM sync_sequence WHERE account_id = ?)';

function tombstoneStmt(env, accountId, entityType, entityId, now) {
  return env.DB.prepare(
    `INSERT INTO tombstones (id, account_id, entity_type, entity_id, server_seq, deleted_at)
     VALUES (?,?,?,?,${SEQ_SUBQUERY},?)
     ON CONFLICT(entity_type, entity_id) DO UPDATE SET server_seq=excluded.server_seq, deleted_at=excluded.deleted_at`
  ).bind(crypto.randomUUID(), accountId, entityType, entityId, accountId, now);
}

class ShiftArchivedError extends Error {
  constructor(shiftId) {
    super('Shift is already archived');
    this.code = 'SHIFT_ARCHIVED';
    this.archivedShiftId = shiftId;
  }
}

async function assertShiftActive(env, accountId, shiftId) {
  const shift = await env.DB.prepare(
    'SELECT id, is_active FROM shifts WHERE id = ? AND account_id = ?'
  ).bind(shiftId, accountId).first();
  if (!shift) throw new Error('Shift not found or unauthorized');
  if (!shift.is_active) throw new ShiftArchivedError(shift.id);
  return shift;
}

/** Construye los statements SQL + detección de conflictos por campo para una operación */
async function buildOperationBatch(env, accountId, op) {
  const now = new Date().toISOString();
  const d = op.data;

  switch (op.type) {
    // ── Empleados: PATCH granular por campo con *_rev ──────────────────────
    case 'PATCH_EMPLOYEE': {
      const { id, fields = {}, baseRevs = {}, createIfMissing } = d;
      if (!id) throw new Error('Employee id required');
      const existing = await env.DB.prepare(
        'SELECT * FROM employees WHERE id = ? AND account_id = ?'
      ).bind(id, accountId).first();

      if (!existing) {
        const initData = createIfMissing || fields;
        if (!initData.nombre) throw new Error('Employee nombre required');
        const stmts = [
          env.DB.prepare(
            `INSERT INTO employees (id, account_id, nombre, rol, color, nombre_rev, rol_rev, color_rev, deleted, server_seq, created_at, updated_at)
             VALUES (?,?,?,?,?,1,1,1,0,${SEQ_SUBQUERY},?,?)`
          ).bind(id, accountId, initData.nombre, initData.rol || '', String(initData.color ?? ''), accountId, now, now),
        ];
        return { statements: stmts, meta: { conflicts: [], revs: { nombre_rev: 1, rol_rev: 1, color_rev: 1 } } };
      }

      const conflicts = [];
      let newNombre = existing.nombre, newRol = existing.rol, newColor = existing.color;
      let newNombreRev = existing.nombre_rev, newRolRev = existing.rol_rev, newColorRev = existing.color_rev;

      if (Object.prototype.hasOwnProperty.call(fields, 'nombre')) {
        const base = Number(baseRevs.nombre_rev ?? existing.nombre_rev);
        if (base >= existing.nombre_rev) {
          newNombre = fields.nombre;
          newNombreRev = existing.nombre_rev + 1;
        } else if (fields.nombre !== existing.nombre) {
          conflicts.push({ entity: 'employee', id, field: 'nombre', clientValue: fields.nombre, serverValue: existing.nombre, serverRev: existing.nombre_rev, resolution: 'server_kept' });
        }
      }
      if (Object.prototype.hasOwnProperty.call(fields, 'rol')) {
        const base = Number(baseRevs.rol_rev ?? existing.rol_rev);
        if (base >= existing.rol_rev) {
          newRol = fields.rol;
          newRolRev = existing.rol_rev + 1;
        } else if (fields.rol !== existing.rol) {
          conflicts.push({ entity: 'employee', id, field: 'rol', clientValue: fields.rol, serverValue: existing.rol, serverRev: existing.rol_rev, resolution: 'server_kept' });
        }
      }
      if (Object.prototype.hasOwnProperty.call(fields, 'color')) {
        const base = Number(baseRevs.color_rev ?? existing.color_rev);
        if (base >= existing.color_rev) {
          newColor = String(fields.color ?? '');
          newColorRev = existing.color_rev + 1;
        } else if (String(fields.color ?? '') !== existing.color) {
          conflicts.push({ entity: 'employee', id, field: 'color', clientValue: fields.color, serverValue: existing.color, serverRev: existing.color_rev, resolution: 'server_kept' });
        }
      }

      const stmts = [
        env.DB.prepare(
          `UPDATE employees SET nombre=?, rol=?, color=?, nombre_rev=?, rol_rev=?, color_rev=?, deleted=0, server_seq=${SEQ_SUBQUERY}, updated_at=?
           WHERE id=? AND account_id=?`
        ).bind(newNombre, newRol, newColor, newNombreRev, newRolRev, newColorRev, accountId, now, id, accountId),
      ];
      return {
        statements: stmts,
        meta: { conflicts, revs: { nombre_rev: newNombreRev, rol_rev: newRolRev, color_rev: newColorRev } },
      };
    }

    // ── Empleados: UPSERT / DELETE (migración y borrado con tombstone) ──────
    case 'UPSERT_EMPLOYEE': {
      const { id, nombre, rol, color, deleted } = d;
      if (!id) throw new Error('Employee id required');
      if (deleted) {
        const stmts = [
          env.DB.prepare(
            `UPDATE employees SET deleted = 1, server_seq = ${SEQ_SUBQUERY}, updated_at = ? WHERE id = ? AND account_id = ?`
          ).bind(accountId, now, id, accountId),
          tombstoneStmt(env, accountId, 'employees', id, now),
        ];
        return { statements: stmts, meta: { deleted: true } };
      }
      const stmts = [
        env.DB.prepare(
          `INSERT INTO employees (id, account_id, nombre, rol, color, nombre_rev, rol_rev, color_rev, deleted, server_seq, created_at, updated_at)
           VALUES (?,?,?,?,?,1,1,1,0,${SEQ_SUBQUERY},?,?)
           ON CONFLICT(id) DO UPDATE SET
             nombre=excluded.nombre, rol=excluded.rol, color=excluded.color,
             nombre_rev=employees.nombre_rev+1, rol_rev=employees.rol_rev+1, color_rev=employees.color_rev+1,
             deleted=0, server_seq=excluded.server_seq, updated_at=excluded.updated_at
           WHERE employees.account_id = excluded.account_id`
        ).bind(id, accountId, nombre, rol || '', String(color ?? ''), accountId, now, now),
      ];
      return { statements: stmts, meta: {} };
    }

    // ── Turno activo: UPSERT o PATCH granular (obs/fecha con *_rev) ─────────
    case 'UPSERT_SHIFT': {
      const { id, fecha, obs, is_active } = d;
      if (!id) throw new Error('Shift id required');
      const existingShift = await env.DB.prepare(
        'SELECT id, is_active FROM shifts WHERE id = ? AND account_id = ?'
      ).bind(id, accountId).first();
      if (existingShift && !existingShift.is_active) {
        throw new ShiftArchivedError(existingShift.id);
      }
      const stmts = [
        env.DB.prepare(
          `INSERT INTO shifts (id, account_id, fecha, obs, fecha_rev, obs_rev, is_active, server_seq, created_at, updated_at)
           VALUES (?,?,?,?,1,1,?,${SEQ_SUBQUERY},?,?)
           ON CONFLICT(id) DO UPDATE SET
             fecha=excluded.fecha, is_active=excluded.is_active,
             server_seq=excluded.server_seq, updated_at=excluded.updated_at
           WHERE shifts.account_id = excluded.account_id`
        ).bind(id, accountId, fecha, obs || '', is_active ? 1 : 0, accountId, now, now),
      ];
      return { statements: stmts, meta: {} };
    }

    case 'PATCH_SHIFT': {
      const { id, fecha, obs, baseRevs = {}, fromArchivedRecovery = false, mergeObsConfirmed = false } = d;
      if (!id) throw new Error('Shift id required');
      const existing = await env.DB.prepare(
        'SELECT * FROM shifts WHERE id = ? AND account_id = ?'
      ).bind(id, accountId).first();
      if (existing && !existing.is_active) {
        throw new ShiftArchivedError(existing.id);
      }
      if (!existing) {
        const stmts = [
          env.DB.prepare(
            `INSERT INTO shifts (id, account_id, fecha, obs, fecha_rev, obs_rev, is_active, server_seq, created_at, updated_at)
             VALUES (?,?,?,?,1,1,1,${SEQ_SUBQUERY},?,?)`
          ).bind(id, accountId, fecha || now.slice(0, 10), obs || '', accountId, now, now),
        ];
        return { statements: stmts, meta: { conflicts: [], revs: { fecha_rev: 1, obs_rev: 1 } } };
      }

      const conflicts = [];
      let newFecha = existing.fecha, newObs = existing.obs;
      let newFechaRev = existing.fecha_rev, newObsRev = existing.obs_rev;

      if (fecha !== undefined && !fromArchivedRecovery) {
        const base = Number(baseRevs.fecha_rev ?? existing.fecha_rev);
        if (base >= existing.fecha_rev) {
          newFecha = fecha;
          newFechaRev = existing.fecha_rev + 1;
        } else if (fecha !== existing.fecha) {
          conflicts.push({ entity: 'shift', id, field: 'fecha', clientValue: fecha, serverValue: existing.fecha, serverRev: existing.fecha_rev, resolution: 'server_kept' });
        }
      }
      if (obs !== undefined) {
        const base = Number(baseRevs.obs_rev ?? existing.obs_rev);
        if (fromArchivedRecovery && existing.obs && !mergeObsConfirmed && obs !== existing.obs) {
          conflicts.push({ entity: 'shift', id, field: 'obs', clientValue: obs, serverValue: existing.obs, serverRev: existing.obs_rev, resolution: 'server_kept' });
        } else if (base >= existing.obs_rev) {
          newObs = obs;
          newObsRev = existing.obs_rev + 1;
        } else if (obs !== existing.obs) {
          conflicts.push({ entity: 'shift', id, field: 'obs', clientValue: obs, serverValue: existing.obs, serverRev: existing.obs_rev, resolution: 'server_kept' });
        }
      }

      const stmts = [
        env.DB.prepare(
          `UPDATE shifts SET fecha=?, obs=?, fecha_rev=?, obs_rev=?, server_seq=${SEQ_SUBQUERY}, updated_at=?
           WHERE id=? AND account_id=?`
        ).bind(newFecha, newObs, newFechaRev, newObsRev, accountId, now, id, accountId),
      ];
      return { statements: stmts, meta: { conflicts, revs: { fecha_rev: newFechaRev, obs_rev: newObsRev } } };
    }

    // ── Empleados en turno (ownership + propagación completa + rev evaluación) ──
    case 'UPSERT_SHIFT_EMPLOYEE': {
      const { id, shift_id, employee_id, nombre, rol, color_idx, eval_score, eval_comentario, deleted, baseRevs = {} } = d;
      if (!id || !shift_id) throw new Error('shift_employee id and shift_id required');

      // Validar ownership y que el turno siga activo
      await assertShiftActive(env, accountId, shift_id);

      // Validar ownership del empleado si se especifica employee_id
      if (employee_id) {
        const empOwner = await env.DB.prepare(
          'SELECT id FROM employees WHERE id = ? AND account_id = ?'
        ).bind(employee_id, accountId).first();
        if (!empOwner) throw new Error('Employee not found or unauthorized');
      }

      if (deleted) {
        const stmts = [
          env.DB.prepare(
            `UPDATE shift_employees SET deleted = 1, server_seq = ${SEQ_SUBQUERY}, updated_at = ?
             WHERE id = ? AND shift_id = ?`
          ).bind(accountId, now, id, shift_id),
          tombstoneStmt(env, accountId, 'shift_employees', id, now),
        ];
        return { statements: stmts, meta: { deleted: true } };
      }

      const existing = await env.DB.prepare(
        'SELECT * FROM shift_employees WHERE id = ? AND shift_id = ?'
      ).bind(id, shift_id).first();

      if (!existing) {
        const sRev = eval_score !== undefined && eval_score !== null ? 1 : 0;
        const cRev = eval_comentario ? 1 : 0;
        const stmts = [
          env.DB.prepare(
            `INSERT INTO shift_employees (id, shift_id, employee_id, nombre, rol, color_idx, eval_score, eval_comentario, eval_score_rev, eval_comentario_rev, deleted, server_seq, updated_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
          ).bind(id, shift_id, employee_id || null, nombre || '', rol || '', Number(color_idx || 0),
            eval_score ?? null, eval_comentario || '', sRev, cRev, accountId, now),
        ];
        return { statements: stmts, meta: { conflicts: [], revs: { eval_score_rev: sRev, eval_comentario_rev: cRev } } };
      }

      const conflicts = [];
      let newScore = existing.eval_score;
      let newScoreRev = existing.eval_score_rev;
      let newComent = existing.eval_comentario;
      let newComentRev = existing.eval_comentario_rev;

      if (eval_score !== undefined) {
        const base = Number(baseRevs.eval_score_rev ?? existing.eval_score_rev);
        if (base >= existing.eval_score_rev) {
          newScore = eval_score;
          newScoreRev = existing.eval_score_rev + 1;
        } else if (eval_score !== existing.eval_score) {
          conflicts.push({ entity: 'shift_employee', id, field: 'eval_score', clientValue: eval_score, serverValue: existing.eval_score, serverRev: existing.eval_score_rev, resolution: 'server_kept' });
        }
      }
      if (eval_comentario !== undefined) {
        const base = Number(baseRevs.eval_comentario_rev ?? existing.eval_comentario_rev);
        if (base >= existing.eval_comentario_rev) {
          newComent = eval_comentario;
          newComentRev = existing.eval_comentario_rev + 1;
        } else if (eval_comentario !== existing.eval_comentario) {
          conflicts.push({ entity: 'shift_employee', id, field: 'eval_comentario', clientValue: eval_comentario, serverValue: existing.eval_comentario, serverRev: existing.eval_comentario_rev, resolution: 'server_kept' });
        }
      }

      const stmts = [
        env.DB.prepare(
          `UPDATE shift_employees
           SET nombre=?, rol=?, color_idx=?, eval_score=?, eval_comentario=?,
               eval_score_rev=?, eval_comentario_rev=?, deleted=0,
               server_seq=${SEQ_SUBQUERY}, updated_at=?
           WHERE id=? AND shift_id=?`
        ).bind(
          nombre ?? existing.nombre,
          rol ?? existing.rol,
          color_idx !== undefined ? Number(color_idx) : existing.color_idx,
          newScore, newComent, newScoreRev, newComentRev,
          accountId, now, id, shift_id
        ),
      ];
      return { statements: stmts, meta: { conflicts, revs: { eval_score_rev: newScoreRev, eval_comentario_rev: newComentRev } } };
    }

    // ── Eventos de turno ───────────────────────────────────────────────────
    case 'ADD_SHIFT_EVENT': {
      const { id, shift_id, shift_employee_id, tipo, desc, hora } = d;
      if (!id || !shift_id) throw new Error('Event id and shift_id required');
      await assertShiftActive(env, accountId, shift_id);

      const stmts = [
        env.DB.prepare(
          `INSERT OR IGNORE INTO shift_events (id, shift_id, shift_employee_id, tipo, desc, hora, deleted, server_seq, created_at)
           VALUES (?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
        ).bind(id, shift_id, shift_employee_id || null, tipo, desc || '', hora || '', accountId, now),
      ];
      return { statements: stmts, meta: {} };
    }

    case 'DELETE_SHIFT_EVENT': {
      const { id, shift_id } = d;
      if (!id || !shift_id) throw new Error('Event id and shift_id required');
      await assertShiftActive(env, accountId, shift_id);

      const stmts = [
        env.DB.prepare(
          `UPDATE shift_events SET deleted = 1, server_seq = ${SEQ_SUBQUERY} WHERE id = ? AND shift_id = ?`
        ).bind(accountId, id, shift_id),
        tombstoneStmt(env, accountId, 'shift_events', id, now),
      ];
      return { statements: stmts, meta: { deleted: true } };
    }

    // ── Incidencias ────────────────────────────────────────────────────────
    case 'ADD_INCIDENT': {
      const { id, shift_id, titulo, desc, emp_id, hora } = d;
      if (!id || !shift_id) throw new Error('Incident id and shift_id required');
      await assertShiftActive(env, accountId, shift_id);

      const stmts = [
        env.DB.prepare(
          `INSERT OR IGNORE INTO incidents (id, shift_id, titulo, desc, emp_id, hora, deleted, server_seq, created_at)
           VALUES (?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
        ).bind(id, shift_id, titulo, desc || '', emp_id || null, hora || '', accountId, now),
      ];
      return { statements: stmts, meta: {} };
    }

    case 'DELETE_INCIDENT': {
      const { id, shift_id } = d;
      if (!id || !shift_id) throw new Error('Incident id and shift_id required');
      await assertShiftActive(env, accountId, shift_id);

      const stmts = [
        env.DB.prepare(
          `UPDATE incidents SET deleted = 1, server_seq = ${SEQ_SUBQUERY} WHERE id = ? AND shift_id = ?`
        ).bind(accountId, id, shift_id),
        tombstoneStmt(env, accountId, 'incidents', id, now),
      ];
      return { statements: stmts, meta: { deleted: true } };
    }

    // ── Historial ──────────────────────────────────────────────────────────
    case 'ADD_HISTORIAL': {
      const { id, fecha, texto, empleados, incidencias, ts } = d;
      if (!id) throw new Error('Historial id required');
      const stmts = [
        env.DB.prepare(
          `INSERT OR IGNORE INTO historial (id, account_id, fecha, texto, empleados_json, incidencias_json, ts, deleted, server_seq, created_at)
           VALUES (?,?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
        ).bind(id, accountId, fecha, texto || '', JSON.stringify(empleados || []),
          JSON.stringify(incidencias || []), ts || Date.now(), accountId, now),
      ];
      return { statements: stmts, meta: {} };
    }

    case 'DELETE_HISTORIAL': {
      const { id } = d;
      if (!id) throw new Error('Historial id required');
      const stmts = [
        env.DB.prepare(
          `UPDATE historial SET deleted = 1, server_seq = ${SEQ_SUBQUERY} WHERE id = ? AND account_id = ?`
        ).bind(accountId, id, accountId),
        tombstoneStmt(env, accountId, 'historial', id, now),
      ];
      return { statements: stmts, meta: { deleted: true } };
    }

    // ── Configuración (granular por campo con *_rev) ───────────────────────
    case 'PATCH_CONFIG':
    case 'UPSERT_CONFIG': {
      const { local_name, encargada, baseRevs = {} } = d;
      const existing = await env.DB.prepare(
        'SELECT * FROM config WHERE account_id = ?'
      ).bind(accountId).first();

      if (!existing) {
        const stmts = [
          env.DB.prepare(
            `INSERT INTO config (account_id, local_name, encargada, local_rev, encargada_rev, server_seq, updated_at)
             VALUES (?,?,?,1,1,${SEQ_SUBQUERY},?)`
          ).bind(accountId, local_name || '', encargada || '', accountId, now),
        ];
        return { statements: stmts, meta: { conflicts: [], revs: { local_rev: 1, encargada_rev: 1 } } };
      }

      const conflicts = [];
      let newLocal = existing.local_name, newEnc = existing.encargada;
      let newLocalRev = existing.local_rev, newEncRev = existing.encargada_rev;

      if (local_name !== undefined) {
        const base = Number(baseRevs.local_rev ?? existing.local_rev);
        if (base >= existing.local_rev) {
          newLocal = local_name;
          newLocalRev = existing.local_rev + 1;
        } else if (local_name !== existing.local_name) {
          conflicts.push({ entity: 'config', id: accountId, field: 'local_name', clientValue: local_name, serverValue: existing.local_name, serverRev: existing.local_rev, resolution: 'server_kept' });
        }
      }
      if (encargada !== undefined) {
        const base = Number(baseRevs.encargada_rev ?? existing.encargada_rev);
        if (base >= existing.encargada_rev) {
          newEnc = encargada;
          newEncRev = existing.encargada_rev + 1;
        } else if (encargada !== existing.encargada) {
          conflicts.push({ entity: 'config', id: accountId, field: 'encargada', clientValue: encargada, serverValue: existing.encargada, serverRev: existing.encargada_rev, resolution: 'server_kept' });
        }
      }

      const stmts = [
        env.DB.prepare(
          `UPDATE config SET local_name=?, encargada=?, local_rev=?, encargada_rev=?, server_seq=${SEQ_SUBQUERY}, updated_at=?
           WHERE account_id=?`
        ).bind(newLocal, newEnc, newLocalRev, newEncRev, accountId, now, accountId),
      ];
      return { statements: stmts, meta: { conflicts, revs: { local_rev: newLocalRev, encargada_rev: newEncRev } } };
    }

    default:
      throw new Error(`Unknown operation type: ${op.type}`);
  }
}

/** POST /sync/migrate — migración desde localStorage */
async function handleMigrate(request, env, json, err, ctx) {
  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }
  const { dryRun = false, data } = body;
  if (!data) return err('data required');

  const ops = [];
  const now = new Date().toISOString();

  // Empleados
  if (Array.isArray(data.empleados)) {
    for (const e of data.empleados) {
      ops.push({ op_id: `migrate-emp-${e.id || crypto.randomUUID()}`, type: 'UPSERT_EMPLOYEE', data: {
        id: e.id || crypto.randomUUID(), nombre: e.nombre, rol: e.rol, color: e.color,
      }});
    }
  }

  // Config
  if (data.turnoConfig) {
    ops.push({ op_id: `migrate-config-${ctx.accountId}`, type: 'UPSERT_CONFIG', data: {
      local_name: data.turnoConfig.local || '', encargada: data.turnoConfig.encargada || '',
    }});
  }

  // Turno activo
  if (data.turnoState) {
    const ts = data.turnoState;
    const shiftId = crypto.randomUUID();
    ops.push({ op_id: `migrate-shift-${shiftId}`, type: 'UPSERT_SHIFT', data: {
      id: shiftId, fecha: ts.fecha || now.slice(0, 10), obs: ts.obs || '', is_active: true,
    }});
    for (const emp of (ts.empleadosEnTurno || [])) {
      const seId = emp.seId || crypto.randomUUID();
      ops.push({ op_id: `migrate-se-${seId}`, type: 'UPSERT_SHIFT_EMPLOYEE', data: {
        id: seId, shift_id: shiftId, employee_id: emp.id, nombre: emp.nombre, rol: emp.rol,
        color_idx: emp.colorIdx || 0, eval_score: emp.eval || null, eval_comentario: emp.evalComentario || '',
      }});
      for (const ev of (emp.eventos || [])) {
        ops.push({ op_id: `migrate-ev-${ev.id || crypto.randomUUID()}`, type: 'ADD_SHIFT_EVENT', data: {
          id: ev.id || crypto.randomUUID(), shift_id: shiftId, shift_employee_id: seId,
          tipo: ev.tipo, desc: ev.desc, hora: ev.hora,
        }});
      }
    }
    for (const inc of (ts.incidencias || [])) {
      ops.push({ op_id: `migrate-inc-${inc.id || crypto.randomUUID()}`, type: 'ADD_INCIDENT', data: {
        id: inc.id || crypto.randomUUID(), shift_id: shiftId, titulo: inc.titulo, desc: inc.desc,
        emp_id: inc.empId || null, hora: inc.hora,
      }});
    }
  }

  // Historial
  if (Array.isArray(data.historial)) {
    for (const h of data.historial) {
      ops.push({ op_id: `migrate-hist-${h.id || h.ts || crypto.randomUUID()}`, type: 'ADD_HISTORIAL', data: {
        id: h.id || crypto.randomUUID(), fecha: h.fecha, texto: h.texto,
        empleados: h.empleados || [], incidencias: h.incidencias || [], ts: h.ts,
      }});
    }
  }

  if (dryRun) {
    return json({ ok: true, dryRun: true, operationsCount: ops.length, operations: ops.slice(0, 5) });
  }

  const fakeRequest = new Request('https://worker/sync/push', {
    method: 'POST', body: JSON.stringify({ operations: ops }),
    headers: { 'Content-Type': 'application/json' },
  });
  return await handleSyncPush(fakeRequest, env, json, err, ctx);
}

/** GET /sync/backups */
async function handleGetBackups(request, env, json, err, ctx) {
  const { results } = await env.DB.prepare(
    'SELECT id, created_at, size_bytes, label FROM backups WHERE account_id = ? ORDER BY created_at DESC LIMIT 20'
  ).bind(ctx.accountId).all();
  return json({ backups: results });
}

/** POST /sync/backups/restore — valida, respalda turno actual y restaura atómicamente en D1 */
async function handleRestoreBackup(request, env, json, err, ctx) {
  let body;
  try { body = await request.json(); } catch { return err('Invalid JSON'); }
  const { backupId } = body;
  if (!backupId) return err('backupId required');

  const backup = await env.DB.prepare(
    'SELECT * FROM backups WHERE id = ? AND account_id = ?'
  ).bind(backupId, ctx.accountId).first();
  if (!backup) return err('Backup not found', 404);

  let snap;
  try {
    snap = JSON.parse(backup.snapshot_json || '{}');
  } catch {
    return err('Corrupted backup snapshot', 422);
  }

  // Validar estructura y pertenencia
  if (!snap || !snap.shift || typeof snap.shift !== 'object' ||
      !Array.isArray(snap.employees) || !Array.isArray(snap.events) || !Array.isArray(snap.incidents)) {
    return err('Invalid backup snapshot structure', 422);
  }
  if (snap.shift.account_id !== ctx.accountId) {
    return err('Backup ownership mismatch', 403);
  }

  const now = new Date().toISOString();
  const stmts = [
    env.DB.prepare('INSERT OR IGNORE INTO sync_sequence (account_id, server_seq) VALUES (?, 0)').bind(ctx.accountId),
    env.DB.prepare('UPDATE sync_sequence SET server_seq = server_seq + 1 WHERE account_id = ? RETURNING server_seq').bind(ctx.accountId),
  ];

  // Si hay turno activo previo: crear respaldo de seguridad y archivarlo
  const activeShift = await env.DB.prepare(
    'SELECT * FROM shifts WHERE account_id = ? AND is_active = 1'
  ).bind(ctx.accountId).first();

  if (activeShift) {
    const { results: curEmps } = await env.DB.prepare('SELECT * FROM shift_employees WHERE shift_id = ?').bind(activeShift.id).all();
    const { results: curEvs } = await env.DB.prepare('SELECT * FROM shift_events WHERE shift_id = ?').bind(activeShift.id).all();
    const { results: curIncs } = await env.DB.prepare('SELECT * FROM incidents WHERE shift_id = ?').bind(activeShift.id).all();
    const safetyJson = JSON.stringify({ shift: activeShift, employees: curEmps, events: curEvs, incidents: curIncs });

    stmts.push(
      env.DB.prepare(
        'INSERT INTO backups (id, account_id, label, snapshot_json, size_bytes, created_at) VALUES (?,?,?,?,?,?)'
      ).bind(crypto.randomUUID(), ctx.accountId, `Pre-restauración (${activeShift.fecha})`, safetyJson, safetyJson.length, now),
      env.DB.prepare(
        `UPDATE shifts SET is_active = 0, closed_at = ?, server_seq = ${SEQ_SUBQUERY}, updated_at = ? WHERE id = ? AND account_id = ?`
      ).bind(now, ctx.accountId, now, activeShift.id, ctx.accountId)
    );
  }

  // Restaurar el turno con nuevo ID activo (o reactivar con seguridad)
  const restoredShiftId = crypto.randomUUID();
  const seIdMap = new Map();

  stmts.push(
    env.DB.prepare(
      `INSERT INTO shifts (id, account_id, fecha, obs, fecha_rev, obs_rev, is_active, server_seq, created_at, updated_at, closed_at)
       VALUES (?,?,?,?,?,?,1,${SEQ_SUBQUERY},?,?,NULL)`
    ).bind(
      restoredShiftId, ctx.accountId, snap.shift.fecha, snap.shift.obs || '',
      Number(snap.shift.fecha_rev || 1), Number(snap.shift.obs_rev || 1),
      ctx.accountId, snap.shift.created_at || now, now
    )
  );

  for (const se of snap.employees) {
    if (se.deleted) continue;
    const newSeId = crypto.randomUUID();
    seIdMap.set(se.id, newSeId);
    stmts.push(
      env.DB.prepare(
        `INSERT INTO shift_employees (id, shift_id, employee_id, nombre, rol, color_idx, eval_score, eval_comentario, eval_score_rev, eval_comentario_rev, deleted, server_seq, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
      ).bind(
        newSeId, restoredShiftId, se.employee_id || null, se.nombre || '', se.rol || '',
        Number(se.color_idx || 0), se.eval_score ?? null, se.eval_comentario || '',
        Number(se.eval_score_rev || 0), Number(se.eval_comentario_rev || 0),
        ctx.accountId, now
      )
    );
  }

  for (const ev of snap.events) {
    if (ev.deleted) continue;
    const mappedSeId = ev.shift_employee_id ? (seIdMap.get(ev.shift_employee_id) || null) : null;
    stmts.push(
      env.DB.prepare(
        `INSERT INTO shift_events (id, shift_id, shift_employee_id, tipo, desc, hora, deleted, server_seq, created_at)
         VALUES (?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
      ).bind(
        crypto.randomUUID(), restoredShiftId, mappedSeId,
        ev.tipo || 'tarea', ev.desc || '', ev.hora || '', ctx.accountId, ev.created_at || now
      )
    );
  }

  for (const inc of snap.incidents) {
    if (inc.deleted) continue;
    stmts.push(
      env.DB.prepare(
        `INSERT INTO incidents (id, shift_id, titulo, desc, emp_id, hora, deleted, server_seq, created_at)
         VALUES (?,?,?,?,?,?,0,${SEQ_SUBQUERY},?)`
      ).bind(
        crypto.randomUUID(), restoredShiftId, inc.titulo || '', inc.desc || '',
        inc.emp_id || null, inc.hora || '', ctx.accountId, inc.created_at || now
      )
    );
  }

  const batchRes = await env.DB.batch(stmts);
  const newSeq = batchRes?.[1]?.results?.[0]?.server_seq || 0;

  return json({
    ok: true,
    restoredShiftId,
    serverSeq: newSeq,
    preRestoreBackupCreated: !!activeShift,
  });
}

/** POST /shifts/archive-and-reset — cierra turno activo y guarda backup atómicamente */
async function handleArchiveAndReset(request, env, json, err, ctx) {
  const shift = await env.DB.prepare(
    'SELECT * FROM shifts WHERE account_id = ? AND is_active = 1'
  ).bind(ctx.accountId).first();
  if (!shift) return json({ ok: true, message: 'No active shift to archive' });

  const now = new Date().toISOString();
  const { results: employees } = await env.DB.prepare(
    'SELECT * FROM shift_employees WHERE shift_id = ? AND deleted = 0'
  ).bind(shift.id).all();
  const { results: events } = await env.DB.prepare(
    'SELECT * FROM shift_events WHERE shift_id = ? AND deleted = 0'
  ).bind(shift.id).all();
  const { results: incidents } = await env.DB.prepare(
    'SELECT * FROM incidents WHERE shift_id = ? AND deleted = 0'
  ).bind(shift.id).all();

  const snapshot = JSON.stringify({ shift, employees, events, incidents });
  const backupId = crypto.randomUUID();

  await env.DB.batch([
    env.DB.prepare('INSERT OR IGNORE INTO sync_sequence (account_id, server_seq) VALUES (?, 0)').bind(ctx.accountId),
    env.DB.prepare('UPDATE sync_sequence SET server_seq = server_seq + 1 WHERE account_id = ? RETURNING server_seq').bind(ctx.accountId),
    env.DB.prepare(
      `UPDATE shifts SET is_active = 0, closed_at = ?, server_seq = ${SEQ_SUBQUERY}, updated_at = ? WHERE id = ? AND account_id = ?`
    ).bind(now, ctx.accountId, now, shift.id, ctx.accountId),
    env.DB.prepare(
      'INSERT INTO backups (id, account_id, label, snapshot_json, size_bytes, created_at) VALUES (?,?,?,?,?,?)'
    ).bind(backupId, ctx.accountId, `Turno ${shift.fecha}`, snapshot, snapshot.length, now),
  ]);

  return json({ ok: true, archivedShiftId: shift.id, backupId });
}

// ══════════════════════════════════════════════════════════════════════════════
// DESERIALIZADORES (D1 → formato cliente)
// ══════════════════════════════════════════════════════════════════════════════

function deserializeEmployee(row) {
  return {
    id: row.id, nombre: row.nombre, rol: row.rol, color: row.color || '',
    nombre_rev: row.nombre_rev ?? 1, rol_rev: row.rol_rev ?? 1, color_rev: row.color_rev ?? 1,
    server_seq: row.server_seq ?? 0, deleted: !!row.deleted,
  };
}
function deserializeShift(row) {
  return {
    id: row.id, fecha: row.fecha, obs: row.obs || '',
    fecha_rev: row.fecha_rev ?? 1, obs_rev: row.obs_rev ?? 1,
    server_seq: row.server_seq ?? 0, is_active: !!row.is_active, closed_at: row.closed_at,
  };
}
function deserializeShiftEmployee(row) {
  return {
    id: row.id, shift_id: row.shift_id, employee_id: row.employee_id,
    nombre: row.nombre, rol: row.rol, color_idx: row.color_idx,
    eval_score: row.eval_score, eval_comentario: row.eval_comentario,
    eval_score_rev: row.eval_score_rev ?? 0, eval_comentario_rev: row.eval_comentario_rev ?? 0,
    server_seq: row.server_seq ?? 0, deleted: !!row.deleted,
  };
}
function deserializeEvent(row) {
  return {
    id: row.id, shift_id: row.shift_id, shift_employee_id: row.shift_employee_id,
    tipo: row.tipo, desc: row.desc, hora: row.hora,
    server_seq: row.server_seq ?? 0, deleted: !!row.deleted,
  };
}
function deserializeIncident(row) {
  return {
    id: row.id, shift_id: row.shift_id, titulo: row.titulo, desc: row.desc,
    emp_id: row.emp_id, hora: row.hora,
    server_seq: row.server_seq ?? 0, deleted: !!row.deleted,
  };
}
function deserializeHistorial(row) {
  return {
    id: row.id, fecha: row.fecha, texto: row.texto,
    empleados: JSON.parse(row.empleados_json || '[]'),
    incidencias: JSON.parse(row.incidencias_json || '[]'),
    ts: row.ts, server_seq: row.server_seq ?? 0, deleted: !!row.deleted,
  };
}
function deserializeConfig(row) {
  return {
    local: row.local_name, encargada: row.encargada,
    local_rev: row.local_rev ?? 1, encargada_rev: row.encargada_rev ?? 1,
    server_seq: row.server_seq ?? 0,
  };
}
