import nodemailer from 'nodemailer';

const defaultPort = Number(process.env.EMAIL_PORT) || 587;

const defaultTransporter = nodemailer.createTransport({
  host: process.env.EMAIL_HOST,
  port: defaultPort,
  secure: defaultPort === 465, // true for 465, false for 587/STARTTLS
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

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

export async function verifyTransporter(transporter = defaultTransporter) {
  return transporter.verify();
}

export async function sendMail({ to, subject, text, html, from, transporter = defaultTransporter }) {
  const resolvedFrom =
    from ||
    process.env.EMAIL_FROM ||
    (transporter?.options?.auth?.user) ||
    process.env.EMAIL_USER ||
    'noreply@egnoto.com';
  return transporter.sendMail({
    from: resolvedFrom,
    to,
    subject,
    text,
    html,
  });
}