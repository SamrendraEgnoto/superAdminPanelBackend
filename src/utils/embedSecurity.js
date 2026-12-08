/**
 * Tenant Embed Security & ISO/US Compliance Helpers.
 *
 * Enforces strict URL/origin validation (HTTPS-only outside localhost, no wildcards,
 * no embedded credentials, no javascript:/data: schemes), normalizes tenant estimator
 * page URLs, validates request origins against per-tenant allowlists, signs/verifies
 * short-lived origin-bound embed session tokens, and builds copy-ready snippets.
 */

import jwt from 'jsonwebtoken';

const MAX_ALLOWED_ORIGINS = 20;
const EMBED_SESSION_PREFIX = 'etk.';
const EMBED_SESSION_TTL = '15m';

const getEmbedTokenSecret = () => {
  const secret = process.env.EMBED_TOKEN_SECRET || process.env.JWT_SECRET;
  if (!secret || (process.env.NODE_ENV === 'production' && secret === 'secret')) {
    throw new Error('EMBED_TOKEN_SECRET or strong JWT_SECRET must be configured.');
  }
  return secret;
};

/**
 * Sign a short-lived, origin-bound embed session token (`etk.<jwt>`).
 * Replaces exposing permanent `*_live_*` embed keys in browser URLs/HTML.
 */
export function signEmbedSessionToken({
  adminId = null,
  superAdminId = null,
  businessDbName = 'api',
  subdomain = '',
  companyName = '',
  estimatorPageUrl = '',
  allowedOrigins = [],
  origin = '',
  scope = 'create-lead-only'
}) {
  const payload = {
    typ: 'embed_session',
    adminId: adminId || null,
    superAdminId: superAdminId || null,
    businessDbName: businessDbName || 'api',
    subdomain: subdomain || '',
    companyName: companyName || '',
    estimatorPageUrl: estimatorPageUrl || '',
    allowedOrigins: Array.isArray(allowedOrigins) ? allowedOrigins : [],
    origin: origin ? String(origin).toLowerCase() : '',
    scope
  };
  return `${EMBED_SESSION_PREFIX}${jwt.sign(payload, getEmbedTokenSecret(), { expiresIn: EMBED_SESSION_TTL })}`;
}

export function isEmbedSessionToken(raw) {
  return typeof raw === 'string' && raw.trim().startsWith(EMBED_SESSION_PREFIX);
}

/**
 * Verify a short-lived `etk.<jwt>` embed session token.
 * Returns decoded payload or null.
 */
export function verifyEmbedSessionToken(raw) {
  if (!isEmbedSessionToken(raw)) return null;
  const token = raw.trim().slice(EMBED_SESSION_PREFIX.length);
  try {
    const decoded = jwt.verify(token, getEmbedTokenSecret());
    if (!decoded || decoded.typ !== 'embed_session') return null;
    return decoded;
  } catch {
    return null;
  }
}

const isLocalHostname = (hostname = '') => {
  const h = String(hostname).toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
};

/**
 * Validate and normalize an origin string (scheme + host + optional port).
 * Throws an Error with `status = 400` if invalid or insecure.
 *
 * @param {string} raw
 * @returns {string} normalized origin (e.g. "https://vmg-staging.vercel.app")
 */
export function normalizeOrigin(raw) {
  const value = String(raw || '').trim();
  if (!value) {
    const err = new Error('Origin cannot be empty.');
    err.status = 400;
    throw err;
  }
  if (value.includes('*')) {
    const err = new Error('Wildcard origins (*) are not permitted for security compliance.');
    err.status = 400;
    throw err;
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    const err = new Error(`Invalid URL/origin format: "${value}"`);
    err.status = 400;
    throw err;
  }

  if (parsed.username || parsed.password) {
    const err = new Error('Credentials in URLs are not permitted.');
    err.status = 400;
    throw err;
  }

  const isHttps = parsed.protocol === 'https:';
  const isLocalHttp = parsed.protocol === 'http:' && isLocalHostname(parsed.hostname);
  if (!isHttps && !isLocalHttp) {
    const err = new Error(`HTTPS is required for non-local origins: "${value}"`);
    err.status = 400;
    throw err;
  }

  return parsed.origin.toLowerCase();
}

/**
 * Validate and normalize a client Estimator page URL (e.g. "https://vmg-staging.vercel.app/estimator").
 * Strips query parameters and hash fragments so stored base URLs stay canonical.
 *
 * @param {string} raw
 * @returns {{ url: string, origin: string }}
 */
export function normalizeEstimatorPageUrl(raw) {
  const value = String(raw || '').trim();
  if (!value) return { url: '', origin: '' };

  if (value.includes('*')) {
    const err = new Error('Wildcard characters (*) are not permitted in Estimator Page URL.');
    err.status = 400;
    throw err;
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    const err = new Error('Invalid Estimator Page URL. Include https:// (e.g. https://yourdomain.com/estimator).');
    err.status = 400;
    throw err;
  }

  if (parsed.username || parsed.password) {
    const err = new Error('Credentials in URLs are not permitted.');
    err.status = 400;
    throw err;
  }

  const isHttps = parsed.protocol === 'https:';
  const isLocalHttp = parsed.protocol === 'http:' && isLocalHostname(parsed.hostname);
  if (!isHttps && !isLocalHttp) {
    const err = new Error('Estimator Page URL must use HTTPS.');
    err.status = 400;
    throw err;
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  const canonicalUrl = cleanPath && cleanPath !== '/'
    ? `${parsed.origin.toLowerCase()}${cleanPath}`
    : parsed.origin.toLowerCase();

  return {
    url: canonicalUrl,
    origin: parsed.origin.toLowerCase()
  };
}

/**
 * Normalize an array or comma/newline-delimited string of allowed origins,
 * automatically including the origin of `estimatorPageUrl` if present.
 *
 * @param {string[]|string} rawList
 * @param {string} [estimatorPageUrl]
 * @returns {string[]}
 */
export function normalizeAllowedOriginsList(rawList, estimatorPageUrl = '') {
  const items = Array.isArray(rawList)
    ? rawList
    : typeof rawList === 'string'
      ? rawList.split(/[\n,]+/)
      : [];

  const set = new Set();

  if (estimatorPageUrl) {
    const { origin } = normalizeEstimatorPageUrl(estimatorPageUrl);
    if (origin) set.add(origin);
  }

  for (const item of items) {
    const trimmed = String(item || '').trim();
    if (!trimmed) continue;
    set.add(normalizeOrigin(trimmed));
    if (set.size > MAX_ALLOWED_ORIGINS) {
      const err = new Error(`Maximum of ${MAX_ALLOWED_ORIGINS} allowed origins per tenant exceeded.`);
      err.status = 400;
      throw err;
    }
  }

  return Array.from(set);
}

/**
 * Extract the browser origin from `Origin` or `Referer` header.
 * Returns null for non-browser / server-to-server calls without Origin or Referer.
 *
 * @param {import('express').Request} req
 * @returns {string|null}
 */
export function extractRequestOrigin(req) {
  if (!req || !req.headers) return null;
  const rawOrigin = req.headers.origin;
  if (typeof rawOrigin === 'string' && rawOrigin.trim() && rawOrigin.trim() !== 'null') {
    try {
      return new URL(rawOrigin.trim()).origin.toLowerCase();
    } catch {
      return null;
    }
  }

  const rawReferer = req.headers.referer || req.headers.referrer;
  if (typeof rawReferer === 'string' && rawReferer.trim()) {
    try {
      return new URL(rawReferer.trim()).origin.toLowerCase();
    } catch {
      return null;
    }
  }

  return null;
}

const getPlatformOrigins = () => {
  const origins = new Set([
    'https://gripestimator.com',
    'https://www.gripestimator.com'
  ]);
  for (const envVal of [process.env.ESTIMATOR_BASE_URL, process.env.FRONTEND_URL, process.env.BACKEND_URL]) {
    if (!envVal) continue;
    try {
      origins.add(new URL(envVal).origin.toLowerCase());
    } catch {}
  }
  return origins;
};

/**
 * Check whether a browser origin is permitted for a tenant.
 * - If the tenant has NO configured `allowedOrigins`, returns true (backward compatibility).
 * - If the caller has no browser Origin (e.g. server-to-server / internal), returns true.
 * - Platform origins (the hosted 3D Estimator itself) are always permitted when embedding.
 *
 * @param {string[]} allowedOrigins
 * @param {string|null} requestOrigin
 * @returns {boolean}
 */
export function isOriginAllowedForTenant(allowedOrigins, requestOrigin) {
  if (!Array.isArray(allowedOrigins) || allowedOrigins.length === 0) return true;
  if (!requestOrigin || requestOrigin === 'unknown' || requestOrigin === 'internal') return true;

  let normalized;
  try {
    normalized = new URL(requestOrigin).origin.toLowerCase();
  } catch {
    return false;
  }

  if (getPlatformOrigins().has(normalized)) return true;

  // Allow localhost in non-production for developer testing
  if (process.env.NODE_ENV !== 'production') {
    try {
      if (isLocalHostname(new URL(normalized).hostname)) return true;
    } catch {}
  }

  return allowedOrigins.map((o) => String(o).toLowerCase()).includes(normalized);
}

export const getEstimatorBaseUrl = () =>
  (process.env.ESTIMATOR_BASE_URL || 'https://gripestimator.com/vmgEstimatorStaging').replace(/\/+$/, '');

export const getEmbedScriptUrl = () => {
  if (process.env.EMBED_SCRIPT_URL) return process.env.EMBED_SCRIPT_URL.trim();
  const backendBase = (process.env.BACKEND_PUBLIC_URL || process.env.BACKEND_URL || 'https://gripestimator.com').replace(/\/+$/, '');
  return `${backendBase}/api/bridge/embed.js`;
};

/**
 * Build:
 *  1. Smart Embed `<script>` snippet (uses public `data-site` slug when available — zero secret keys in HTML/URLs)
 *  2. Server-Side Proxy snippet (Next.js / Nginx — keeps `X-Embed-Key` strictly server-to-server)
 *  3. Direct `<iframe>` fallback snippet
 */
export function buildEmbedSnippets(key, subdomain = '') {
  const estimatorBase = getEstimatorBaseUrl();
  const scriptUrl = getEmbedScriptUrl();
  const safeKey = String(key || 'YOUR_EMBED_KEY');
  const safeSubdomain = String(subdomain || '').trim();

  const scriptAttr = safeSubdomain
    ? `  data-site="${safeSubdomain}"`
    : `  data-tenant="${safeKey}"`;

  const scriptSnippet = `<div id="grip-estimator"></div>\n<script\n  src="${scriptUrl}"\n${scriptAttr}\n  data-estimator-url="${estimatorBase}"\n  async>\n</script>`;

  const proxySnippet = `// next.config.mjs (Server-Side Proxy — zero keys in browser)\nasync rewrites() {\n  return [\n    {\n      source: '/estimator/:path*',\n      destination: '${estimatorBase}/:path*'\n    }\n  ];\n}\n// Or Nginx reverse proxy header (server-to-server):\n// proxy_set_header X-Embed-Key "${safeKey}";`;

  const iframeSnippet = `<iframe \n  src="${estimatorBase}/?tenant=${encodeURIComponent(safeKey)}" \n  width="100%" \n  height="820px" \n  frameborder="0" \n  allow="fullscreen; clipboard-write" \n  referrerpolicy="strict-origin-when-cross-origin" \n  title="3D Building Estimator">\n</iframe>`;

  return { scriptSnippet, proxySnippet, iframeSnippet };
}

