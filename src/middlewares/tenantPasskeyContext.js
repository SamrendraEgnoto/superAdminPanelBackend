import { setTenantPasskey, ensureTenantDEK } from '../services/tenantCrypto.js';

/**
 * Mount AFTER authenticateJWT (or before public routes as a no-op).
 * Manages tenant DEK resolution server-side via KMS/Vault without requiring
 * the frontend to store or transmit encryption passkeys. If a legacy client
 * still supplies an `x-tenant-passkey` header, it is also accepted in-memory.
 */
export async function tenantPasskeyContext(req, res, next) {
  try {
    if (req.user && req.user.id) {
      const tenantAdminId = String(req.user.adminId || req.user.id);
      const passkey = req.headers['x-tenant-passkey'];
      if (passkey) {
        setTenantPasskey(tenantAdminId, passkey);
      }
      await ensureTenantDEK(tenantAdminId).catch(() => null);
    }
  } catch (_) {
    // Non-blocking fallback
  }
  next();
}