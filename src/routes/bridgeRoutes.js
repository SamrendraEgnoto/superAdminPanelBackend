import express from 'express';
import rateLimit from 'express-rate-limit';
import * as bridgeCtrl from '../controllers/bridgeController.js';
import { serveEmbedScript } from '../controllers/embedScriptController.js';
import { authenticateJWT } from '../middlewares/auth.js';
import embedKeyAuth from '../middlewares/embedKeyAuth.js';
import enforceHTTPS from '../utils/enforceHTTPS.js';

const router = express.Router();

// Public loader script (<script src=".../api/bridge/embed.js">)
router.get('/embed.js', serveEmbedScript);

const embedSessionLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false
});

router.use(enforceHTTPS);

// Public embed session exchange (site + Origin -> short-lived etk.* token)
router.post('/embed/session', embedSessionLimiter, bridgeCtrl.issueEmbedSession);

// Embed-key-authenticated route (no JWT). Declared BEFORE authenticateJWT so it
// bypasses the tenant JWT requirement while still being fully authenticated via
// the resolve-able embed key.
router.post('/embed/leads', embedKeyAuth, bridgeCtrl.submitLeadFromEmbed);

router.use(authenticateJWT);

router.post('/leads', bridgeCtrl.submitLeadFromEstimator);

export default router;
