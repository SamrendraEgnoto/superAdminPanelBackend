import nodemailer from 'nodemailer';

let cachedDefaultTransporter = null;

function getDefaultTransporter() {
  if (cachedDefaultTransporter) return cachedDefaultTransporter;
  const port = Number(process.env.EMAIL_PORT) || 587;
  cachedDefaultTransporter = nodemailer.createTransport({
    host: process.env.EMAIL_HOST,
    port,
    secure: port === 465, // true for 465, false for 587/STARTTLS
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
  });
  return cachedDefaultTransporter;
}

/**
 * Creates a dynamic transporter based on provided SMTP config
 */
export function createTransporter(config) {
  const port = Number(config.port) || 587;
  return nodemailer.createTransport({
    host: config.host,
    port,
    secure: port === 465,
    auth: {
      user: config.user,
      pass: config.pass,
    },
  });
}

export async function verifyTransporter(transporter) {
  return (transporter || getDefaultTransporter()).verify();
}

export async function sendMail({ to, subject, text, html, from, transporter }) {
  const activeTransporter = transporter || getDefaultTransporter();
  const resolvedFrom =
    from ||
    process.env.EMAIL_FROM ||
    (activeTransporter?.options?.auth?.user) ||
    process.env.EMAIL_USER ||
    'noreply@egnoto.com';
  return activeTransporter.sendMail({
    from: resolvedFrom,
    to,
    subject,
    text,
    html,
  });
}