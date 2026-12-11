import Settings from '../models/Settings.js';
import { createTransporter, sendMail, verifyTransporter } from '../utils/mailer.js';

/**
 * Get settings for the current user or global settings
 */
export const getSettings = async (req, res, next) => {
  try {
    const userId = req.user.id;
    
    // Try to find user-specific settings
    let settings = await Settings.findOne({ userId });
    
    // If no settings exist for this user, return default or global settings
    if (!settings) {
      // In a real multi-tenant app, you might want to return global defaults
      // For now, let's create a default record for the user if it doesn't exist
      settings = new Settings({ userId });
      await settings.save();
    }
    
    res.status(200).json({
      success: true,
      data: settings
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Update settings for the current user
 */
export const updateSettings = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const allowedSections = ['notifications', 'appearance', 'system', 'integration'];

    // Flatten allowed sections into dot-notation $set so partial updates preserve sibling keys
    // and immutable fields like _id / userId are never written to MongoDB.
    const setOps = { updatedAt: new Date() };
    for (const section of allowedSections) {
      const sectionData = body[section];
      if (sectionData && typeof sectionData === 'object' && !Array.isArray(sectionData)) {
        for (const [k, v] of Object.entries(sectionData)) {
          if (k === '_id' || k === '__v' || v === undefined) continue;
          setOps[`${section}.${k}`] = v;
        }
      }
    }

    let settings = await Settings.findOneAndUpdate(
      { userId },
      { $set: setOps },
      { new: true, upsert: true, runValidators: true }
    );

    res.status(200).json({
      success: true,
      message: 'Settings updated successfully',
      data: settings
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Verify SMTP settings and optionally send a test email
 * @route POST /api/settings/test-email
 */
export const testEmailSettings = async (req, res) => {
  const userId = req.user.id;
  const settings = await Settings.findOne({ userId });
  const integration = settings?.integration || {};
  const hasCustom = Boolean(integration.smtpHost && integration.smtpUser && integration.smtpPassword);

  const transporter = hasCustom
    ? createTransporter({
        host: integration.smtpHost,
        port: integration.smtpPort || 587,
        user: integration.smtpUser,
        pass: integration.smtpPassword
      })
    : undefined;

  try {
    await verifyTransporter(transporter);

    const recipient = (req.body?.to || req.user?.email || '').trim();
    let emailSent = false;
    if (req.body?.sendTest === true && recipient && recipient.includes('@')) {
      await sendMail({
        to: recipient,
        subject: 'Grip Estimator — Email Configuration Test',
        text: 'Your SMTP email configuration is verified and working properly.',
        html: '<p>Your SMTP email configuration is <strong>verified</strong> and working properly.</p>',
        from: hasCustom ? (integration.fromAddress || integration.smtpUser) : undefined,
        transporter
      });
      emailSent = true;
    }

    if (settings && hasCustom) {
      await Settings.findOneAndUpdate(
        { userId },
        { $set: { 'integration.isVerified': true } }
      );
    }

    return res.status(200).json({
      success: true,
      mode: hasCustom ? 'custom_smtp' : 'system_default',
      verified: true,
      emailSent,
      message: emailSent
        ? `SMTP verified and test email sent to ${recipient}`
        : 'SMTP connection and credentials verified successfully'
    });
  } catch (error) {
    if (settings && hasCustom) {
      await Settings.findOneAndUpdate(
        { userId },
        { $set: { 'integration.isVerified': false } }
      ).catch(() => null);
    }
    return res.status(400).json({
      success: false,
      mode: hasCustom ? 'custom_smtp' : 'system_default',
      verified: false,
      message: `SMTP verification failed: ${error.message}`
    });
  }
};
