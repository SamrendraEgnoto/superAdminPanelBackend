/**
 * Shared helpers for in-portal password updates across SuperAdmin, Admin, and User models.
 * Always assigns onto a Mongoose document and calls `.save()` so model pre-save hooks hash with bcrypt.
 */

const MIN_PASSWORD_LENGTH = 6;

/**
 * Strip password-change keys from `updates` and, when a self-service password change
 * was requested (`currentPassword` / `newPassword`), verify `currentPassword` and save `newPassword`.
 *
 * @param {object} params
 * @param {import('mongoose').Model} params.Model
 * @param {string} params.accountId
 * @param {object} params.updates Mutable shallow copy of req.body
 * @returns {Promise<{ passwordChanged: boolean, account: object|null, error: { status: number, message: string }|null }>}
 */
export async function applyProfilePasswordChange({ Model, accountId, updates }) {
  const { currentPassword, newPassword } = updates;
  delete updates.currentPassword;
  delete updates.newPassword;
  delete updates.confirmPassword;
  delete updates.password;

  const hasCurrent = currentPassword !== undefined && String(currentPassword).length > 0;
  const hasNew = newPassword !== undefined && String(newPassword).length > 0;

  if (!hasCurrent && !hasNew) {
    return { passwordChanged: false, account: null, error: null };
  }

  if (!hasCurrent || !hasNew) {
    return {
      passwordChanged: false,
      account: null,
      error: { status: 400, message: 'Current password and new password are required' }
    };
  }

  const trimmedNew = String(newPassword).trim();
  if (trimmedNew.length < MIN_PASSWORD_LENGTH) {
    return {
      passwordChanged: false,
      account: null,
      error: { status: 400, message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` }
    };
  }

  const account = await Model.findById(accountId);
  if (!account) {
    return {
      passwordChanged: false,
      account: null,
      error: { status: 404, message: 'Account not found' }
    };
  }

  const matches = await account.comparePassword(String(currentPassword));
  if (!matches) {
    return {
      passwordChanged: false,
      account: null,
      error: { status: 400, message: 'Current password is incorrect' }
    };
  }

  account.password = trimmedNew;
  account.updatedAt = Date.now();
  await account.save();

  return { passwordChanged: true, account, error: null };
}

/**
 * Extract and validate an optional admin-initiated password update from `updates`
 * so `findByIdAndUpdate` never writes plaintext passwords to the database.
 *
 * @param {object} updates Mutable shallow copy of req.body
 * @returns {{ password: string|null, error: { status: number, message: string }|null }}
 */
export function extractOptionalPassword(updates) {
  const raw = updates.password;
  delete updates.password;

  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { password: null, error: null };
  }

  const trimmed = String(raw).trim();
  if (trimmed.length < MIN_PASSWORD_LENGTH) {
    return {
      password: null,
      error: { status: 400, message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` }
    };
  }

  return { password: trimmed, error: null };
}

/**
 * Persist a new password via `.save()` so Mongoose pre-save bcrypt hashing executes.
 * Only modifies `password` and `updatedAt` so encrypted PII fields are not re-encrypted.
 *
 * @param {import('mongoose').Model} Model
 * @param {string} accountId
 * @param {string|null} password
 * @returns {Promise<object|null>}
 */
export async function saveNewPassword(Model, accountId, password) {
  if (!password) return null;
  const doc = await Model.findById(accountId);
  if (!doc) return null;
  doc.password = password;
  doc.updatedAt = Date.now();
  await doc.save();
  return doc;
}

