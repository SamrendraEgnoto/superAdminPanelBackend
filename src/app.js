import express from 'express';
import morgan from 'morgan';
import helmet from 'helmet';
import cors from 'cors';
import path from 'path';
import mongoose from 'mongoose';
import { fileURLToPath } from 'url';
import errorHandler from './middlewares/errorHandler.js';
import authRoutes from './routes/authRoutes.js';
import superAdminRoutes from './routes/superAdminRoutes.js';
import adminRoutes from './routes/adminRoutes.js';
import userRoutes from './routes/userRoutes.js';
import buildingRoutes from './routes/buildingRoutes.js';
import bridgeRoutes from "./routes/bridgeRoutes.js";
import customerRightsRoutes from './routes/customerRights.js';
import reportRoutes from "./routes/reportRoutes.js";
import settingsRoutes from "./routes/settingsRoutes.js";
import internalRoutes from "./routes/internalRouter.js";
import notificationRoutes from "./routes/notificationRoutes.js";
import { serveEmbedScript } from './controllers/embedScriptController.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);

const buildPlatformOrigins = () => {
  const raw = [
    process.env.ALLOWED_CORS_ORIGINS || '',
    process.env.FRONTEND_URL || '',
    process.env.BACKEND_URL || '',
    process.env.ESTIMATOR_BASE_URL || '',
    process.env.ESTIMATOR_NODE_URL || ''
  ]
    .join(',')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const origins = new Set();
  for (const candidate of raw) {
    try {
      origins.add(new URL(candidate).origin.toLowerCase());
    } catch {
      // Ignore malformed env entries
    }
  }
  return origins;
};

const isLocalDevOrigin = (origin) => {
  try {
    const parsed = new URL(origin);
    return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  } catch {
    return false;
  }
};

const isPublicEmbedPath = (reqPath = '') =>
  reqPath.startsWith('/api/bridge') ||
  reqPath.startsWith('/api/buildings/public') ||
  reqPath.startsWith('/api/customer') ||
  reqPath === '/embed.js' ||
  reqPath === '/api/health';

const BASE_CORS_OPTIONS = {
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Embed-Key',
    'X-Embed-Token',
    'X-Tenant-Key',
    'X-Tenant-Passkey',
    'x-tenant-passkey',
    'X-API-Key',
    'X-Requested-With'
  ]
};

// ===== MIDDLEWARE =====
app.use((req, res, next) => {
  const allowAny = isPublicEmbedPath(req.path);
  const platformOrigins = buildPlatformOrigins();
  const allowLocalFallback =
    process.env.NODE_ENV !== 'production' ||
    String(process.env.FRONTEND_URL || '').includes('localhost') ||
    String(process.env.FRONTEND_URL || '').includes('127.0.0.1');

  cors({
    ...BASE_CORS_OPTIONS,
    origin: (origin, callback) => {
      if (!origin || allowAny) return callback(null, true);
      const norm = String(origin).trim().toLowerCase();
      if (platformOrigins.has(norm)) return callback(null, true);
      if (allowLocalFallback && isLocalDevOrigin(norm)) return callback(null, true);
      return callback(new Error('Origin not allowed by platform CORS policy'));
    }
  })(req, res, next);
});

app.use((req, res, next) => {
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use(morgan('dev'));
app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  crossOriginEmbedderPolicy: false
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve static files on both /uploads and /api/uploads (Nginx forwards /api/* to Express),
// with MongoDB uploaded_files fallback when disk file is on another instance.
const uploadsDir = path.join(__dirname, '../uploads');
app.use(['/uploads', '/api/uploads'], express.static(uploadsDir));

const SAFE_AVATAR_FILENAME_RE = /^[A-Za-z0-9._-]{1,160}$/;
app.get(['/uploads/avatars/:filename', '/api/uploads/avatars/:filename'], async (req, res) => {
  const filename = String(req.params.filename || '').trim();
  if (!SAFE_AVATAR_FILENAME_RE.test(filename)) {
    return res.status(400).end();
  }
  try {
    const fileDoc = await mongoose.connection.db
      .collection('uploaded_files')
      .findOne({ filename });
    if (!fileDoc || !fileDoc.data) {
      return res.status(404).end();
    }
    const buf = Buffer.isBuffer(fileDoc.data)
      ? fileDoc.data
      : Buffer.from(fileDoc.data.buffer || fileDoc.data);
    res.setHeader('Content-Type', fileDoc.contentType || 'application/octet-stream');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    return res.status(200).send(buf);
  } catch {
    return res.status(404).end();
  }
});

// ===== ROUTES =====
app.use('/api/auth', authRoutes);
app.use('/api/superadmin', superAdminRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/users', userRoutes);
app.use('/api/buildings', buildingRoutes);
app.use('/api/reports', reportRoutes);
app.use('/api/settings', settingsRoutes);
app.use('/api/bridge', bridgeRoutes);
app.use('/api/notifications', notificationRoutes);

// Public customer-rights router (token-based, no admin JWT)
app.use('/api/customer', customerRightsRoutes);

// INTERNAL SERVICE API — service-to-service only. Shared-secret guarded, and in
// production blocked at the network layer (localhost / internal network only).
app.use('/api/internal', internalRoutes);

// Public loader script alias
app.get('/embed.js', serveEmbedScript);

// Root route
app.get('/', (req, res) => {
  res.json({
    message: 'Super Admin Panel API is running!',
    status: 'OK',
    timestamp: new Date()
  });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date() });
});

// Error handler (must be last)
app.use(errorHandler);

export default app;
