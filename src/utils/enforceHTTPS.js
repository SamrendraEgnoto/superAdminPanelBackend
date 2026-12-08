/**
 * HTTPS Enforcement Middleware for Bridge Routes
 * Ensures bridge traffic only occurs over HTTPS.
 * In production, this should be enforced at the proxy/load balancer level.
 * This middleware provides application-level enforcement and logging.
 */
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

const enforceHTTPS = (req, res, next) => {
  // In production, enforce HTTPS (while permitting local loopback dev/testing and trusted proxy TLS)
  const isProduction = process.env.NODE_ENV === 'production';
  const hostname = String(req.hostname || '').toLowerCase();
  const isLocal = LOCAL_HOSTS.has(hostname) || LOCAL_HOSTS.has(String(req.ip || ''));
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';

  if (isProduction && !isHttps && !isLocal) {
    console.warn(`[HTTPS] Non-HTTPS request detected on bridge endpoint (${req.method} ${req.originalUrl}). Request rejected.`);
    return res.status(503).json({
      message: 'Service Unavailable: Bridge endpoints require HTTPS'
    });
  }

  next();
};

export default enforceHTTPS;