import { randomBytes } from 'crypto';
import Admin from '../models/Admin.js';
import SuperAdmin from '../models/SuperAdmin.js';
import AuditLog from '../models/AuditLog.js';

const IP_REGEX = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|::1|[0-9a-f:]+$/i;
const safeIp = (ip) => (ip && IP_REGEX.test(String(ip)) ? String(ip) : undefined);

const ensureEntitySubdomain = async (entity, Model) => {
  if (entity.subdomain) return entity.subdomain;
  const rawName = entity.companyName || (entity.firstName ? `${entity.firstName}-${entity.lastName || entity.role || 'tenant'}` : entity.role || 'tenant');
  const base = String(rawName)
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '') || 'tenant';
  let candidate = base;
  let suffix = 1;
  // eslint-disable-next-line no-await-in-loop
  while (await Model.exists({ subdomain: candidate })) {
    candidate = `${base}-${++suffix}`;
  }
  entity.subdomain = candidate;
  return candidate;
};

export function listCrmKeysForEntity(entity) {
  const now = new Date();
  return (entity.crmKeys || []).map((k) => ({
    _id: k._id,
    keyPrefix: k.key ? `${k.key.slice(0, 26)}...` : '',
    scope: k.scope || 'crm-read-leads',
    createdAt: k.createdAt,
    revokedAt: k.revokedAt,
    expiresAt: k.expiresAt,
    lastUsedAt: k.lastUsedAt,
    isActive: !k.revokedAt && (!k.expiresAt || k.expiresAt > now)
  }));
}

export async function generateCrmKeyForEntity({ entity, Model, targetType, req }) {
  const subdomain = await ensureEntitySubdomain(entity, Model);
  entity.crmKeys = entity.crmKeys || [];
  const now = new Date();
  const activeCount = entity.crmKeys.filter((k) => !k.revokedAt && (!k.expiresAt || k.expiresAt > now)).length;
  if (activeCount >= 10) {
    const err = new Error('CRM API key limit reached (10). Rotate or revoke existing keys.');
    err.status = 400;
    throw err;
  }

  const hex = randomBytes(24).toString('hex');
  const key = `crm_${subdomain}_live_${hex}`;

  entity.crmKeys.push({
    key,
    scope: 'crm-read-leads',
    createdAt: now,
    revokedAt: null,
    expiresAt: null,
    lastUsedAt: null
  });
  await entity.save();

  const savedEntry = entity.crmKeys[entity.crmKeys.length - 1];

  await AuditLog.create({
    actorId: req.user.id,
    actorRole: req.user.role,
    action: 'crm_key.generate',
    actionCategory: 'auth',
    targetType,
    targetId: entity._id,
    ipAddress: safeIp(req.ip || req.headers?.['x-forwarded-for']),
    metadata: { keyPrefix: key.slice(0, 26), scope: 'crm-read-leads', subdomain }
  }).catch(() => null);

  return {
    _id: savedEntry?._id,
    key,
    keyPrefix: `${key.slice(0, 26)}...`,
    subdomain,
    scope: 'crm-read-leads',
    estimatorPageUrl: entity.estimatorPageUrl || '',
    allowedOrigins: entity.allowedOrigins || []
  };
}

export async function rotateCrmKeyForEntity({ entity, Model, targetType, keyOrId, req }) {
  const subdomain = await ensureEntitySubdomain(entity, Model);
  entity.crmKeys = entity.crmKeys || [];
  const existing = entity.crmKeys.find(
    (k) => String(k._id) === String(keyOrId) || k.key === String(keyOrId)
  );
  if (!existing) {
    const err = new Error('CRM API key not found');
    err.status = 404;
    throw err;
  }

  // 72-hour grace window before old key expires
  existing.expiresAt = new Date(Date.now() + 72 * 60 * 60 * 1000);
  existing.revokedAt = null;

  const hex = randomBytes(24).toString('hex');
  const newKey = `crm_${subdomain}_live_${hex}`;
  entity.crmKeys.push({
    key: newKey,
    scope: existing.scope || 'crm-read-leads',
    createdAt: new Date(),
    revokedAt: null,
    expiresAt: null,
    lastUsedAt: null
  });
  await entity.save();

  const savedEntry = entity.crmKeys[entity.crmKeys.length - 1];

  await AuditLog.create({
    actorId: req.user.id,
    actorRole: req.user.role,
    action: 'crm_key.rotate',
    actionCategory: 'auth',
    targetType,
    targetId: entity._id,
    ipAddress: safeIp(req.ip || req.headers?.['x-forwarded-for']),
    metadata: {
      oldPrefix: existing.key ? existing.key.slice(0, 26) : '',
      newPrefix: newKey.slice(0, 26)
    }
  }).catch(() => null);

  return {
    _id: savedEntry?._id,
    key: newKey,
    keyPrefix: `${newKey.slice(0, 26)}...`,
    subdomain,
    gracePeriodHours: 72
  };
}

export async function revokeCrmKeyForEntity({ entity, targetType, keyOrId, req }) {
  entity.crmKeys = entity.crmKeys || [];
  const existing = entity.crmKeys.find(
    (k) => String(k._id) === String(keyOrId) || k.key === String(keyOrId)
  );
  if (!existing) {
    const err = new Error('CRM API key not found');
    err.status = 404;
    throw err;
  }

  existing.revokedAt = new Date();
  await entity.save();

  await AuditLog.create({
    actorId: req.user.id,
    actorRole: req.user.role,
    action: 'crm_key.revoke',
    actionCategory: 'auth',
    targetType,
    targetId: entity._id,
    ipAddress: safeIp(req.ip || req.headers?.['x-forwarded-for']),
    metadata: { keyPrefix: existing.key ? existing.key.slice(0, 26) : '' }
  }).catch(() => null);

  return { revoked: true };
}

/**
 * Strictly resolve a tenant-scoped CRM Pull API key (`crmKeys.key`).
 * Never uses prefix, ObjectId, or subdomain fallbacks.
 */
export async function resolveCrmKey(rawKey) {
  if (!rawKey || typeof rawKey !== 'string') {
    return { valid: false, reason: 'missing_key' };
  }
  const cleanKey = rawKey.trim();
  if (!cleanKey) return { valid: false, reason: 'missing_key' };

  let entity = await Admin.findOne({ 'crmKeys.key': cleanKey, isActive: { $ne: false } });
  let isSuperAdmin = false;
  if (!entity) {
    entity = await SuperAdmin.findOne({ 'crmKeys.key': cleanKey, isActive: { $ne: false } });
    if (entity) isSuperAdmin = true;
  }

  if (!entity) return { valid: false, reason: 'unknown_key' };

  const entry = (entity.crmKeys || []).find((k) => k.key === cleanKey);
  if (!entry) return { valid: false, reason: 'unknown_key' };

  const entityId = entity._id.toString();
  if (entry.revokedAt) return { valid: false, reason: 'revoked', adminId: entityId, isSuperAdmin };
  if (entry.expiresAt && entry.expiresAt.getTime() < Date.now()) {
    return { valid: false, reason: 'expired', adminId: entityId, isSuperAdmin };
  }

  entry.lastUsedAt = new Date();
  await entity.save().catch(() => null);

  const displayName =
    entity.companyName || `${entity.firstName || ''} ${entity.lastName || ''}`.trim() || '';

  return {
    valid: true,
    adminId: isSuperAdmin ? null : entityId,
    superAdminId: isSuperAdmin ? entityId : (entity.createdById || entity.createdBy || null),
    isSuperAdmin,
    scope: entry.scope || 'crm-read-leads',
    businessDbName: entity.subdomain ? `estimator_${entity.subdomain}` : 'api',
    subdomain: entity.subdomain || '',
    companyName: displayName,
    estimatorPageUrl: entity.estimatorPageUrl || '',
    allowedOrigins: Array.isArray(entity.allowedOrigins) ? entity.allowedOrigins : []
  };
}
