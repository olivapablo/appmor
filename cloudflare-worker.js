/**
 * Cloudflare Worker proxy para Appmor.
 *
 * Secretos requeridos en Cloudflare (Environment Variables -> Secret):
 * - GROQ_API_KEY
 * - GEMINI_API_KEY
 * - TURNSTILE_SECRET_KEY
 *
 * Binding requerido para Rate Limiting por IP (Cloudflare Workers Rate Limiting API):
 * - RATE_LIMITER (simple: limit = 5, period = 60)
 * IMPORTANTE: Si el binding RATE_LIMITER no está configurado en Cloudflare,
 * el límite de solicitudes por IP NO estará activo.
 */

const ALLOWED_ORIGIN = 'https://olivapablo.github.io';
const ALLOWED_TURNSTILE_HOSTNAME = 'olivapablo.github.io';
const TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const MAX_BODY_BYTES = 24 * 1024; // 24 KB
const MAX_PROMPT_CHARS = 16000;
const UPSTREAM_TIMEOUT_MS = 25000;
const TURNSTILE_TIMEOUT_MS = 8000;

const PROVIDERS = {
  groq: {
    url: 'https://api.groq.com/openai/v1/chat/completions',
    model: 'openai/gpt-oss-120b',
    secretName: 'GROQ_API_KEY',
  },
  gemini: {
    url: 'https://generativelanguage.googleapis.com/v1beta/interactions',
    model: 'gemini-3.8-flash',
    secretName: 'GEMINI_API_KEY',
  },
};

function buildCorsHeaders(origin) {
  const headers = {
    Vary: 'Origin',
  };
  if (origin === ALLOWED_ORIGIN) {
    headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGIN;
    headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Turnstile-Token';
    headers['Access-Control-Max-Age'] = '86400';
  }
  return headers;
}

function jsonResponse(payload, status, origin, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...buildCorsHeaders(origin),
      ...extraHeaders,
    },
  });
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

function extractGroqText(data) {
  const content = data?.choices?.[0]?.message?.content;
  return typeof content === 'string' ? content.trim() : '';
}

function extractGeminiText(data) {
  if (typeof data?.output_text === 'string' && data.output_text.trim()) {
    return data.output_text.trim();
  }

  // Interactions API: steps[] con type === "model_output" y content[] con { type: "text", text: "..." }
  if (Array.isArray(data?.steps)) {
    const parts = [];
    for (const step of data.steps) {
      if (step?.type !== 'model_output') continue;
      if (Array.isArray(step.content)) {
        for (const item of step.content) {
          if (item?.type === 'text' && typeof item?.text === 'string') {
            parts.push(item.text);
          }
        }
      } else if (Array.isArray(step?.content?.parts)) {
        for (const p of step.content.parts) {
          if (typeof p?.text === 'string') parts.push(p.text);
        }
      } else if (typeof step?.text === 'string') {
        parts.push(step.text);
      }
    }
    const joined = parts.join('').trim();
    if (joined) return joined;
  }

  // Compatibilidad adicional con outputs[] si el endpoint devuelve ese formato
  if (Array.isArray(data?.outputs)) {
    const parts = [];
    for (const out of data.outputs) {
      if (out?.type === 'text' && typeof out?.text === 'string') {
        parts.push(out.text);
      } else if (Array.isArray(out?.content)) {
        for (const item of out.content) {
          if (item?.type === 'text' && typeof item?.text === 'string') {
            parts.push(item.text);
          }
        }
      }
    }
    const joined = parts.join('').trim();
    if (joined) return joined;
  }

  return '';
}

async function verifyTurnstileToken(token, secretKey, clientIp) {
  const formBody = new URLSearchParams();
  formBody.set('secret', secretKey);
  formBody.set('response', token);
  if (clientIp && clientIp !== 'unknown') {
    formBody.set('remoteip', clientIp);
  }

  const resp = await fetchWithTimeout(
    TURNSTILE_VERIFY_URL,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: formBody.toString(),
    },
    TURNSTILE_TIMEOUT_MS
  );

  if (!resp.ok) {
    throw new Error('TURNSTILE_UNAVAILABLE');
  }

  const result = await resp.json();
  return Boolean(
    result &&
    result.success === true &&
    result.hostname === ALLOWED_TURNSTILE_HOSTNAME
  );
}

async function callProvider(provider, prompt, apiKey) {
  const cfg = PROVIDERS[provider];
  let headers;
  let body;

  if (provider === 'groq') {
    headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    };
    body = JSON.stringify({
      model: cfg.model,
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.7,
      max_tokens: 2000,
    });
  } else {
    headers = {
      'Content-Type': 'application/json',
      'x-goog-api-key': apiKey,
    };
    body = JSON.stringify({
      model: cfg.model,
      input: prompt,
      store: false,
    });
  }

  const resp = await fetchWithTimeout(
    cfg.url,
    {
      method: 'POST',
      headers,
      body,
    },
    UPSTREAM_TIMEOUT_MS
  );

  if (!resp.ok) {
    throw new Error('UPSTREAM_ERROR');
  }

  const data = await resp.json();
  const text = provider === 'groq' ? extractGroqText(data) : extractGeminiText(data);

  if (!text) {
    throw new Error('EMPTY_MODEL_RESPONSE');
  }

  return text;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin');

    // Rechazar solicitudes sin Origin o con Origin distinto de https://olivapablo.github.io
    if (!origin || origin !== ALLOWED_ORIGIN) {
      return jsonResponse({ error: 'Origen no autorizado.' }, 403, origin);
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: buildCorsHeaders(origin),
      });
    }

    if (request.method !== 'POST') {
      return jsonResponse(
        { error: 'Método no permitido.' },
        405,
        origin,
        { Allow: 'POST, OPTIONS' }
      );
    }

    if (url.pathname !== '/') {
      return jsonResponse({ error: 'Ruta no encontrada.' }, 404, origin);
    }

    const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';

    // Rate limiting por IP (requiere binding RATE_LIMITER configurado en Cloudflare)
    if (env?.RATE_LIMITER && typeof env.RATE_LIMITER.limit === 'function') {
      const { success } = await env.RATE_LIMITER.limit({ key: clientIp });
      if (!success) {
        return jsonResponse(
          { error: 'Límite de solicitudes excedido. Intentá nuevamente en un minuto.' },
          429,
          origin
        );
      }
    }

    // Verificar token de Cloudflare Turnstile
    const turnstileToken = request.headers.get('X-Turnstile-Token');
    if (typeof turnstileToken !== 'string' || !turnstileToken.trim()) {
      return jsonResponse({ error: 'Verificación de seguridad requerida.' }, 403, origin);
    }

    const turnstileSecret = env?.TURNSTILE_SECRET_KEY;
    if (typeof turnstileSecret !== 'string' || !turnstileSecret.trim()) {
      return jsonResponse(
        { error: 'El servicio de verificación no está disponible en este momento.' },
        502,
        origin
      );
    }

    try {
      const isTurnstileValid = await verifyTurnstileToken(turnstileToken.trim(), turnstileSecret, clientIp);
      if (!isTurnstileValid) {
        return jsonResponse({ error: 'Verificación de seguridad inválida.' }, 403, origin);
      }
    } catch (_) {
      return jsonResponse(
        { error: 'No se pudo completar la verificación de seguridad.' },
        502,
        origin
      );
    }

    // Verificar tamaño máximo del cuerpo (24 KB)
    const contentLengthHeader = request.headers.get('Content-Length');
    if (contentLengthHeader !== null) {
      const declaredBytes = Number(contentLengthHeader);
      if (Number.isFinite(declaredBytes) && declaredBytes > MAX_BODY_BYTES) {
        return jsonResponse(
          { error: 'El cuerpo de la solicitud supera el límite de 24 KB.' },
          413,
          origin
        );
      }
    }

    let rawBuffer;
    try {
      rawBuffer = await request.arrayBuffer();
    } catch (_) {
      return jsonResponse({ error: 'No se pudo leer el cuerpo de la solicitud.' }, 400, origin);
    }

    if (rawBuffer.byteLength > MAX_BODY_BYTES) {
      return jsonResponse(
        { error: 'El cuerpo de la solicitud supera el límite de 24 KB.' },
        413,
        origin
      );
    }

    let payload;
    try {
      const rawText = new TextDecoder('utf-8', { fatal: true }).decode(rawBuffer);
      payload = JSON.parse(rawText);
    } catch (_) {
      return jsonResponse({ error: 'Cuerpo JSON inválido.' }, 400, origin);
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return jsonResponse({ error: 'El cuerpo debe ser un objeto JSON.' }, 400, origin);
    }

    const keys = Object.keys(payload);
    if (!keys.every((k) => k === 'provider' || k === 'prompt')) {
      return jsonResponse(
        { error: 'Solo se permiten los campos provider y prompt.' },
        400,
        origin
      );
    }

    const { provider, prompt } = payload;

    if (typeof provider !== 'string' || !Object.prototype.hasOwnProperty.call(PROVIDERS, provider)) {
      return jsonResponse(
        { error: 'Proveedor inválido. Valores permitidos: groq, gemini.' },
        400,
        origin
      );
    }

    if (typeof prompt !== 'string' || prompt.trim().length === 0) {
      return jsonResponse(
        { error: 'El prompt es obligatorio y no puede estar vacío.' },
        400,
        origin
      );
    }

    if (prompt.length > MAX_PROMPT_CHARS) {
      return jsonResponse(
        { error: 'El prompt supera el máximo permitido de 16000 caracteres.' },
        400,
        origin
      );
    }

    const secretName = PROVIDERS[provider].secretName;
    const apiKey = env?.[secretName];
    if (typeof apiKey !== 'string' || !apiKey.trim()) {
      return jsonResponse(
        { error: 'El servicio de IA no está disponible en este momento.' },
        502,
        origin
      );
    }

    try {
      const text = await callProvider(provider, prompt, apiKey);
      return jsonResponse({ text }, 200, origin);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return jsonResponse(
          { error: 'El proveedor de IA excedió el tiempo de espera.' },
          502,
          origin
        );
      }
      return jsonResponse(
        { error: 'Error al procesar la solicitud con el proveedor de IA.' },
        502,
        origin
      );
    }
  },
};
