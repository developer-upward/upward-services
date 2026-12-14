// The gateway's HTTP handling, shared by the standalone server (server.mjs) and the Express mount in the Render
// services app (mount.cjs). Paths are relative to where it is mounted: /healthz, /v1/sessions/... The app signs exactly
// that relative path, so the gateway URL saved in Companion Manager includes the mount prefix.
import { signRequest, verifyRequest } from './signing.mjs';
import { SessionManager, GatewayFailure } from './sessions.mjs';

const MAX_BODY = 9_000_000; // a prepared image (≤ 5 MB) as base64 plus text

/**
 * @param {{ secret: string, appEventsUrl?: string, dataDir?: string, maxSessions?: number,
 *   pacing?: { minGapMs?: number, jitterMs?: number, maxQueue?: number }, log?: Console }} options
 */
export function createWhatsAppGateway({ secret, appEventsUrl = '', dataDir = './data', maxSessions = 200, pacing = {}, log = console }) {
  if (!secret || secret.length < 32) throw new Error('The WhatsApp gateway secret must be at least 32 characters.');

  async function notifyApp(sessionId, event) {
    if (!appEventsUrl) return;
    const url = new URL(appEventsUrl);
    const body = JSON.stringify({ sessionId, event });
    for (let attempt = 0; attempt < 4; attempt++) {
      const timestamp = String(Date.now());
      try {
        const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-upward-timestamp': timestamp, 'x-upward-signature': signRequest(secret, timestamp, 'POST', url.pathname, body) }, body, signal: AbortSignal.timeout(10_000) });
        if (res.ok) return;
      } catch { /* retry */ }
      await new Promise(r => setTimeout(r, 2000 * 2 ** attempt));
    }
    log.warn(`[gateway] could not deliver ${event} for ${sessionId}`);
  }

  const manager = new SessionManager({
    dataDir, maxSessions, log, onEvent: notifyApp,
    pacing: { minGapMs: pacing.minGapMs ?? 4000, jitterMs: pacing.jitterMs ?? 3000, maxQueue: pacing.maxQueue ?? 12 },
  });

  function readBody(req) {
    // Behind Express a JSON body parser may already have read the stream; it keeps the exact bytes on req.rawBody.
    if (Buffer.isBuffer(req.rawBody)) return req.rawBody.length > MAX_BODY ? Promise.reject(new GatewayFailure('too_large', 413)) : Promise.resolve(req.rawBody.toString('utf8'));
    // Read by something else without keeping the bytes: an empty body, so the signature check fails closed.
    if (req.readableEnded) return Promise.resolve('');
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = [];
      req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new GatewayFailure('too_large', 413)); req.destroy(); } else chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }
  const send = (res, status, json) => { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(json)); };

  /** Node `(req, res)` handler. `req.url` must be relative to the mount point (Express strips the prefix). */
  async function handle(req, res) {
    const url = new URL(req.url ?? '/', 'http://gateway');
    try {
      if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true, sessions: manager.count() });
      // Cheap pre-check before buffering a body: a request with no fresh timestamp and well-formed signature is refused unread.
      if (!/^\d{10,16}$/.test(String(req.headers['x-upward-timestamp'] ?? '')) || !/^[0-9a-f]{64}$/.test(String(req.headers['x-upward-signature'] ?? ''))) return send(res, 401, { error: 'unauthorized' });
      if (Number(req.headers['content-length'] ?? 0) > MAX_BODY) return send(res, 413, { error: 'too_large' });
      const raw = req.method === 'GET' || req.method === 'DELETE' ? '' : await readBody(req);
      const authentic = verifyRequest(secret, { timestamp: req.headers['x-upward-timestamp'], signature: req.headers['x-upward-signature'], method: req.method, path: url.pathname + url.search, body: raw });
      if (!authentic) return send(res, 401, { error: 'unauthorized' });
      const body = raw ? JSON.parse(raw) : {};
      const parts = url.pathname.split('/').filter(Boolean); // v1 sessions [id] [groups|messages|channels|contacts]
      if (parts[0] !== 'v1' || parts[1] !== 'sessions') return send(res, 404, { error: 'not_found' });
      const id = parts[2];

      if (req.method === 'POST' && !id) {
        const mode = body.mode === 'code' ? 'code' : 'qr';
        const phone = typeof body.phone === 'string' ? body.phone.replace(/\D/g, '') : undefined;
        if (mode === 'code' && !/^[1-9][0-9]{6,14}$/.test(phone ?? '')) return send(res, 400, { error: 'bad_phone' });
        return send(res, 202, await manager.start(String(body.sessionId ?? ''), { mode, phone }));
      }
      if (!id || !manager.validId(id)) return send(res, 400, { error: 'bad_session' });
      if (req.method === 'GET' && !parts[3]) { const snap = manager.snapshot(id); return snap ? send(res, 200, snap) : send(res, 404, { error: 'no_session' }); }
      if (req.method === 'GET' && parts[3] === 'groups') return send(res, 200, { groups: await manager.groups(id, { refresh: true }) });
      if (req.method === 'POST' && parts[3] === 'messages') return send(res, 200, await manager.send(id, body));
      if (req.method === 'POST' && parts[3] === 'channels') return send(res, 200, await manager.channel(id, body.invite));
      if (req.method === 'POST' && parts[3] === 'contacts') return send(res, 200, await manager.contact(id, body.phone));
      if (req.method === 'DELETE' && !parts[3]) { await manager.logout(id); return send(res, 200, { ok: true }); }
      return send(res, 404, { error: 'not_found' });
    } catch (e) {
      if (e instanceof GatewayFailure) return send(res, e.status, { error: e.code });
      if (e instanceof SyntaxError) return send(res, 400, { error: 'bad_json' });
      log.error('[gateway] request failed', e?.message ?? 'error');
      return send(res, 502, { error: 'upstream' });
    }
  }

  /** Reconnects the numbers stored on disk, one every 0.75 s; call once after the server starts listening. */
  const restore = () => manager.restoreAll().catch(e => log.error('[gateway] restore failed', e?.message ?? 'error'));

  return { handle, restore, manager };
}
