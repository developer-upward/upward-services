// Mounts the WhatsApp gateway inside an existing Express app (the Render "upward-services" server.js), under
// /whatsapp-gateway by default. Copy this folder into that project as ./whatsapp-gateway and call:
//
//   require('./whatsapp-gateway/mount.cjs').mountWhatsAppGateway(app);
//
// right after the security-header middleware and BEFORE the JSON body parser, session and Companion middleware, so
// the signed request body reaches the gateway untouched. Settings come from the service's environment:
//   WHATSAPP_GATEWAY_SECRET      required, 32+ characters, same value as WHATSAPP_GATEWAY_SECRET in Companion Manager
//   WHATSAPP_GATEWAY_DATA_DIR    persistent disk path for the linked sessions (default /var/data/whatsapp)
//   WHATSAPP_GATEWAY_EVENTS_URL  default https://connect.vutesa.com/api/companion/whatsapp/events
//   WHATSAPP_GATEWAY_MAX_SESSIONS, WHATSAPP_GATEWAY_SEND_MIN_GAP_MS, WHATSAPP_GATEWAY_SEND_JITTER_MS, WHATSAPP_GATEWAY_SEND_QUEUE_MAX
// Without a valid secret it answers 503 and never stops the rest of the server.
const path = require('path');
const { pathToFileURL } = require('url');

function mountWhatsAppGateway(app, { prefix = '/whatsapp-gateway', env = process.env, log = console } = {}) {
  const secret = String(env.WHATSAPP_GATEWAY_SECRET || '').trim();
  const notConfigured = (req, res) => { res.status(503).set('cache-control', 'no-store').json({ error: 'not_configured' }); };
  if (secret.length < 32) {
    log.warn('[gateway] WhatsApp gateway is off: set WHATSAPP_GATEWAY_SECRET (32+ characters).');
    app.use(prefix, notConfigured);
    return;
  }
  const num = (value, fallback) => (Number.isFinite(Number(value)) && String(value).trim() !== '' ? Number(value) : fallback);

  const ready = import(pathToFileURL(path.join(__dirname, 'handler.mjs')).href).then(({ createWhatsAppGateway }) => {
    const gateway = createWhatsAppGateway({
      secret,
      appEventsUrl: env.WHATSAPP_GATEWAY_EVENTS_URL || 'https://connect.vutesa.com/api/companion/whatsapp/events',
      dataDir: env.WHATSAPP_GATEWAY_DATA_DIR || '/var/data/whatsapp',
      maxSessions: num(env.WHATSAPP_GATEWAY_MAX_SESSIONS, 200),
      pacing: { minGapMs: num(env.WHATSAPP_GATEWAY_SEND_MIN_GAP_MS, 4000), jitterMs: num(env.WHATSAPP_GATEWAY_SEND_JITTER_MS, 3000), maxQueue: num(env.WHATSAPP_GATEWAY_SEND_QUEUE_MAX, 12) },
      log,
    });
    void gateway.restore();
    log.log(`[gateway] WhatsApp gateway mounted at ${prefix}`);
    return gateway;
  });
  ready.catch((e) => log.error('[gateway] WhatsApp gateway failed to start', e && e.message ? e.message : 'error'));

  // Express strips the prefix, so req.url is /healthz or /v1/sessions/...: exactly the path the app signs.
  app.use(prefix, (req, res) => {
    ready.then((gateway) => gateway.handle(req, res), () => notConfigured(req, res));
  });
}

module.exports = { mountWhatsAppGateway };
