import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import Admin from '../models/Admin.js';
import SuperAdmin from '../models/SuperAdmin.js';
import AuditLog from '../models/AuditLog.js';
import {
  extractRequestOrigin,
  isEmbedSessionToken,
  isOriginAllowedForTenant,
  signEmbedSessionToken,
  verifyEmbedSessionToken
} from '../utils/embedSecurity.js';

// Placeholder actor for system-level audit records where no admin resolves.
const PLACEHOLDER_ACTOR = '000000000000000000000000';
const IP_REGEX = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|::1|[0-9a-f:]+$/i;
const safeIp = (ip) => (ip && IP_REGEX.test(String(ip)) ? String(ip) : undefined);

// Extract the embed token or embed key from headers (canonical), then query/body fallbacks.
const extractKey = (req) =>
  (req.headers && req.headers['x-embed-token']) ||
  (req.headers && req.headers['x-embed-key']) ||
  (req.headers && req.headers['x-tenant-key']) ||
  (req.query && (req.query.embedToken || req.query.key || req.query.tenant || req.query.tenantId || req.query.embedKey)) ||
  (req.body && (req.body.embedToken || req.body.key || req.body.tenant || req.body.tenantId || req.body.embedKey)) ||
  null;

const maskKey = (key) => (key ? `${String(key).slice(0, 20)}...` : null);

const writeAudit = async ({ req, action, key, adminId, reason = null, origin = null }) => {
  try {
    const rawIp = req.ip || (req.headers && req.headers['x-forwarded-for']);
    await AuditLog.create({
      actorId: adminId || PLACEHOLDER_ACTOR,
      actorRole: 'system',
      action,
      actionCategory: 'auth',
      targetType: 'admin',
      targetId: adminId || undefined,
      ipAddress: safeIp(rawIp),
      metadata: {
        key: maskKey(key),
        reason: reason || '',
        ...(origin ? { origin } : {})
      }
    });
  } catch (err) {
    console.error(`[EmbedKeyAuth] Failed to write audit (${action}):`, err.message);
  }
};

const deriveBusinessDbName = (admin) =>
  admin && admin.subdomain ? `estimator_${admin.subdomain}` : null;

const buildResolvedPayload = (entity, isSuperAdmin, scope = 'create-lead-only') => {
  const entityId = entity._id.toString();
  const displayName = entity.companyName || `${entity.firstName || ''} ${entity.lastName || ''}`.trim() || '';
  return {
    valid: true,
    adminId: isSuperAdmin ? null : entityId,
    superAdminId: isSuperAdmin ? entityId : (entity.createdById || entity.createdBy || null),
    isSuperAdmin,
    scope,
    businessDbName: deriveBusinessDbName(entity) || 'api',
    subdomain: entity.subdomain || '',
    companyName: displayName,
    estimatorPageUrl: entity.estimatorPageUrl || '',
    allowedOrigins: Array.isArray(entity.allowedOrigins) ? entity.allowedOrigins : []
  };
};

/**
 * Resolve and validate an embed key without express req/res plumbing.
 * Shared by the embed-key middleware and the internal validate endpoint.
 * Supports both Admin and Delegated SuperAdmin embed keys.
 *
 * @param {string} key embed key (x-embed-key value or direct tenant ID)
 * @param {string} [origin] origin for lastUsedOrigin bookkeeping
 * @returns {{valid:false, reason:string, adminId?:string}|{valid:true, adminId:string, superAdminId:string, isSuperAdmin:boolean, scope:string, businessDbName:string}}
 */
export async function resolveEmbedKey(key, origin = 'unknown') {
  if (!key) return { valid: false, reason: 'missing_key' };

  const rawKey = String(key).trim();

  // 0. Short-lived origin-bound embed session token (`etk.<jwt>`)
  if (isEmbedSessionToken(rawKey)) {
    const decoded = verifyEmbedSessionToken(rawKey);
    if (!decoded) {
      return { valid: false, reason: 'invalid_or_expired_session' };
    }
    const isSuperAdmin = Boolean(!decoded.adminId && decoded.superAdminId);
    if (origin && origin !== 'unknown' && origin !== 'internal' && decoded.origin) {
      try {
        const reqOrigin = new URL(origin).origin.toLowerCase();
        const isAllowed =
          reqOrigin === decoded.origin ||
          isOriginAllowedForTenant(decoded.allowedOrigins, reqOrigin);
        if (!isAllowed) {
          return {
            valid: false,
            reason: 'origin_not_allowed',
            adminId: decoded.adminId || decoded.superAdminId,
            isSuperAdmin
          };
        }
      } catch {
        return { valid: false, reason: 'origin_not_allowed' };
      }
    }
    return {
      valid: true,
      adminId: decoded.adminId || null,
      superAdminId: decoded.superAdminId || null,
      isSuperAdmin,
      isSessionToken: true,
      scope: decoded.scope || 'create-lead-only',
      businessDbName: decoded.businessDbName || 'api',
      subdomain: decoded.subdomain || '',
      companyName: decoded.companyName || '',
      estimatorPageUrl: decoded.estimatorPageUrl || '',
      allowedOrigins: Array.isArray(decoded.allowedOrigins) ? decoded.allowedOrigins : []
    };
  }

  // 1. Strict exact match on active embedKeys.key (no subdomain/companyName/ObjectId fallbacks)
  let entity = await Admin.findOne({ 'embedKeys.key': rawKey, isActive: { $ne: false } });
  let isSuperAdmin = false;
  if (!entity) {
    entity = await SuperAdmin.findOne({ 'embedKeys.key': rawKey, isActive: { $ne: false } });
    if (entity) isSuperAdmin = true;
  }

  if (!entity) return { valid: false, reason: 'unknown_key' };

  const entry = (entity.embedKeys || []).find((k) => k.key === rawKey);
  if (!entry) return { valid: false, reason: 'unknown_key' };

  const entityId = entity._id.toString();
  if (entry.revokedAt) return { valid: false, reason: 'revoked', adminId: entityId, isSuperAdmin };
  if (entry.expiresAt && entry.expiresAt.getTime() < Date.now()) {
    return { valid: false, reason: 'expired', adminId: entityId, isSuperAdmin };
  }

  entry.lastUsedAt = new Date();
  entry.lastUsedOrigin = origin;
  await entity.save().catch(() => null);

  return buildResolvedPayload(entity, isSuperAdmin, entry.scope || 'create-lead-only');
}

/**
 * Exchange a public tenant site slug (`subdomain`) + verified browser origin
 * (or an exact embed key + origin) for a short-lived (15m) origin-bound session token.
 */
export async function createEmbedSessionForSite({ site = '', key = '', origin = '' } = {}) {
  const cleanSite = String(site || '').trim().toLowerCase();
  const cleanKey = String(key || '').trim();

  if (cleanKey) {
    const resolved = await resolveEmbedKey(cleanKey, origin || 'unknown');
    if (!resolved.valid) {
      return { valid: false, status: resolved.reason === 'revoked' || resolved.reason === 'expired' ? 403 : 401, reason: resolved.reason };
    }
    if (!isOriginAllowedForTenant(resolved.allowedOrigins, origin)) {
      return { valid: false, status: 403, reason: 'origin_not_allowed' };
    }
    const token = signEmbedSessionToken({ ...resolved, origin });
    return { ...resolved, token, expiresIn: 900 };
  }

  if (!cleanSite || !/^[a-z0-9-]{2,80}$/.test(cleanSite)) {
    return { valid: false, status: 400, reason: 'invalid_site' };
  }

  let entity = await Admin.findOne({ subdomain: cleanSite, adminType: 'tenant', isActive: { $ne: false } });
  let isSuperAdmin = false;
  if (!entity) {
    entity = await SuperAdmin.findOne({ subdomain: cleanSite, role: 'delegated', isActive: { $ne: false } });
    if (entity) isSuperAdmin = true;
  }
  if (!entity) {
    return { valid: false, status: 404, reason: 'unknown_site' };
  }

  const now = Date.now();
  const hasActiveKey = (entity.embedKeys || []).some(
    (k) => !k.revokedAt && (!k.expiresAt || k.expiresAt.getTime() > now)
  );
  if (!hasActiveKey) {
    return { valid: false, status: 403, reason: 'no_active_embed_key' };
  }

  const allowedOrigins = Array.isArray(entity.allowedOrigins) ? entity.allowedOrigins : [];
  if (allowedOrigins.length === 0) {
    return {
      valid: false,
      status: 403,
      reason: 'allowed_origins_not_configured',
      adminId: entity._id.toString()
    };
  }

  if (!origin || !isOriginAllowedForTenant(allowedOrigins, origin)) {
    return {
      valid: false,
      status: 403,
      reason: 'origin_not_allowed',
      adminId: entity._id.toString()
    };
  }

  const payload = buildResolvedPayload(entity, isSuperAdmin, 'create-lead-only');
  const token = signEmbedSessionToken({ ...payload, origin });
  return { ...payload, token, expiresIn: 900 };
}

// Per-key rate limiter: 60 requests / minute, keyed on the embed key.
const keyLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    const key = extractKey(req);
    if (key) return `embed:${key}`;
    return ipKeyGenerator(req);
  },
  handler: async (req, res, next) => {
    const key = extractKey(req);
    let adminId = null;
    if (key) {
      const found = await Admin.findOne({ 'embedKeys.key': key }).catch(() => null);
      if (found) adminId = found._id.toString();
    }
    await writeAudit({ req, action: 'embed_key.rejected', key, adminId, reason: 'rate_limit_exceeded' });
    res.status(429).json({ success: false, message: 'Too many requests. Rate limit exceeded.' });
  }
});

/**
 * Validate an embed key and resolve the owning admin.
 * - Rejects if the key is missing or unknown.
 * - Rejects if revokedAt is set or expiresAt has passed (grace rotation).
 * - Updates lastUsedAt / lastUsedOrigin on success.
 * - Attaches req.adminId (and req.embedKeyScope) for downstream handlers.
 * - Writes an audit entry for every accepted / rejected lookup.
 */
export default async function embedKeyAuth(req, res, next) {
  keyLimiter(req, res, async (err) => {
    if (err) return next(err);

    const key = extractKey(req);
    if (!key) {
      await writeAudit({ req, action: 'embed_key.rejected', key: null, adminId: null, reason: 'missing_key' });
      return res.status(401).json({ success: false, message: 'Embed key is required' });
    }

    try {
      const reqOrigin = extractRequestOrigin(req);
      const result = await resolveEmbedKey(key, reqOrigin || req.ip || 'unknown');

      if (!result.valid) {
        await writeAudit({ req, action: 'embed_key.rejected', key, adminId: result.adminId || null, reason: result.reason, origin: reqOrigin });
        if (result.reason === 'revoked' || result.reason === 'expired') {
          return res.status(403).json({ success: false, message: `Embed key has been ${result.reason}` });
        }
        return res.status(401).json({ success: false, message: 'Invalid embed key' });
      }

      if (!isOriginAllowedForTenant(result.allowedOrigins, reqOrigin)) {
        await writeAudit({
          req,
          action: 'embed_key.origin_rejected',
          key,
          adminId: result.adminId || result.superAdminId || null,
          reason: 'origin_not_allowed',
          origin: reqOrigin
        });
        return res.status(403).json({ success: false, message: 'Origin is not authorized for this embed key' });
      }

      req.adminId = result.adminId;
      req.superAdminId = result.superAdminId;
      req.isSuperAdmin = result.isSuperAdmin;
      req.embedKeyScope = result.scope;
      req.tenantAllowedOrigins = result.allowedOrigins || [];
      req.tenantEstimatorPageUrl = result.estimatorPageUrl || '';

      await writeAudit({ req, action: 'embed_key.use', key, adminId: result.adminId || result.superAdminId, origin: reqOrigin });

      return next();
    } catch (e) {
      return next(e);
    }
  });
}

