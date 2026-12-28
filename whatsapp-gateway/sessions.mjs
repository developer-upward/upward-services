// One linked-device WhatsApp session per Upward social account. Holds the socket, the pairing state (QR or code),
// the member's group list and the send queue. Credentials live only in DATA_DIR/<sessionId> on this service's disk.
import { mkdir, readFile, rm, writeFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { Pacer, IdempotencyStore, BusyError } from './pacing.mjs';

const GROUP_JID = /^[0-9]{5,20}(-[0-9]{5,20})?@g\.us$/;
const CHANNEL_JID = /^[0-9]{5,30}@newsletter$/;
const CONTACT_JID = /^[1-9][0-9]{6,14}@s\.whatsapp\.net$/;
const INVITE = /^[A-Za-z0-9_-]{10,60}$/;
const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const GROUPS_TTL_MS = 10 * 60_000;
const MAX_QR_REFRESHES = 6;
const MAX_RECONNECTS = 8;

/**
 * Answers Baileys' "was this message already asked for again?" with yes, always. For an incoming message it cannot read,
 * Baileys asks the member's phone to send it again; WhatsApp can refuse that, and Baileys leaves the refusal unhandled,
 * which stopped the whole service about 500 times from 2026-12-25 to 28. The gateway only sends, so it never needs the copy.
 * The normal retry receipt still goes out.
 */
export const NO_PHONE_RESEND = { get: () => true, set: () => true, del: () => 0, flushAll: () => undefined };

export class GatewayFailure extends Error {
  constructor(code, status) { super(code); this.code = code; this.status = status; }
}

/**
 * Whether stored keys belong to a linked phone. `registered` alone is not enough: Baileys sets it only for pairing-code
 * links, so a number linked by QR keeps `registered: false` for life. Both kinds get `account` once the phone confirms.
 */
export function isLinked(creds) { return Boolean(creds?.registered || (creds?.account && creds?.me?.id)); }

export class SessionManager {
  constructor({ dataDir, maxSessions, pacing, onEvent, log = console, loadBaileys }) {
    Object.assign(this, { dataDir, maxSessions, pacing, onEvent, log });
    this.loadBaileys = loadBaileys ?? (() => import('@whiskeysockets/baileys'));
    this.sessions = new Map();
    this.restoring = false;
    /** Linked sessions whose keys are still on disk but could not be opened at start-up. */
    this.unopened = new Set();
  }

  validId(id) { return typeof id === 'string' && SESSION_ID.test(id); }
  dir(id) { return join(this.dataDir, id); }

  async restoreAll() {
    this.restoring = true;
    try { await this.restoreStored(); } finally { this.restoring = false; }
  }

  async restoreStored() {
    await mkdir(this.dataDir, { recursive: true });
    const ids = (await readdir(this.dataDir, { withFileTypes: true })).filter(e => e.isDirectory() && this.validId(e.name)).map(e => e.name);
    // Staggered so a restart does not open hundreds of sockets in the same second.
    for (const id of ids) {
      // Only a pairing that never finished is erased. A linked number's keys stay on disk whatever goes wrong here:
      // erasing them would silently unlink the member.
      let linked = true;
      try { linked = isLinked(JSON.parse(await readFile(join(this.dir(id), 'creds.json'), 'utf8'))); }
      catch (e) { if (e?.code === 'ENOENT') linked = false; else { this.unopened.add(id); this.log.warn(`[gateway] ${id} keys could not be read`); continue; } }
      if (!linked) { await rm(this.dir(id), { recursive: true, force: true }).catch(() => undefined); continue; }
      try { await this.open(id, { mode: 'qr' }); }
      catch (e) { this.unopened.add(id); this.log.warn(`[gateway] ${id} could not be restored: ${e?.message ?? 'error'}`); }
      await new Promise(r => setTimeout(r, 750));
    }
    this.log.info(`[gateway] restored ${this.sessions.size} session(s)`);
  }

  snapshot(id) {
    const s = this.sessions.get(id);
    if (!s) return null;
    return { state: s.state, ...(s.state === 'qr' && s.qr ? { qr: s.qr, qrSeq: s.qrSeq } : {}), ...(s.state === 'code' && s.code ? { code: s.code } : {}), ...(s.jid ? { jid: s.jid, phone: s.phone, ...(s.name ? { name: s.name } : {}) } : {}) };
  }
  count() { return this.sessions.size; }
  /** While stored sessions are still reconnecting (or could not be opened yet), a missing session is late, not gone. */
  missing(id) { return this.restoring || this.unopened.has(id) ? new GatewayFailure('starting', 503) : new GatewayFailure('no_session', 404); }

  /** Starts pairing for a new session (or resumes a stored one). */
  async start(id, { mode, phone }) {
    if (!this.validId(id)) throw new GatewayFailure('bad_session', 400);
    const existing = this.sessions.get(id);
    if (existing && existing.state === 'open') return this.snapshot(id);
    if (existing) await this.close(id, { erase: false });
    if (!this.sessions.has(id) && this.sessions.size >= this.maxSessions) throw new GatewayFailure('capacity', 503);
    await this.open(id, { mode, phone });
    return this.snapshot(id);
  }

  async open(id, { mode, phone }) {
    const baileys = await this.loadBaileys();
    const makeWASocket = baileys.default ?? baileys.makeWASocket;
    const { useMultiFileAuthState, DisconnectReason, Browsers, fetchLatestBaileysVersion } = baileys;
    await mkdir(this.dir(id), { recursive: true });
    const { state, saveCreds } = await useMultiFileAuthState(this.dir(id));
    const { version } = await fetchLatestBaileysVersion().catch(() => ({ version: undefined }));
    const sentPath = join(this.dir(id), 'sent.json');
    let entries = [];
    try { entries = JSON.parse(await readFile(sentPath, 'utf8')); } catch { /* first run */ }
    const record = this.sessions.get(id) ?? {
      id, state: 'starting', qr: null, qrSeq: 0, code: null, jid: null, phone: null, name: null, sock: null, groups: null, groupsAt: 0, reconnects: 0,
      mode, phone_hint: phone ?? null, wasRegistered: isLinked(state.creds),
      pacer: new Pacer(this.pacing), sent: new IdempotencyStore({ entries }), sentPath,
    };
    Object.assign(record, { mode, phone_hint: phone ?? record.phone_hint, state: 'starting', qr: null, code: null });
    this.sessions.set(id, record);
    this.unopened.delete(id);

    const sock = makeWASocket({ ...(version ? { version } : {}), auth: state, browser: Browsers.macOS('Upward'), printQRInTerminal: false, syncFullHistory: false, markOnlineOnConnect: false, generateHighQualityLinkPreview: false, placeholderResendCache: NO_PHONE_RESEND });
    record.sock = sock;
    sock.ev.on('creds.update', saveCreds);
    sock.ev.on('connection.update', async update => {
      if (record.sock !== sock) return;
      const { connection, lastDisconnect, qr } = update;
      if (qr) {
        if (record.mode === 'code' && record.phone_hint && !state.creds.registered) {
          if (!record.code) {
            try { const raw = await sock.requestPairingCode(record.phone_hint); record.code = `${raw.slice(0, 4)}-${raw.slice(4)}`; record.state = 'code'; this.tell(id, 'pairing'); }
            catch (e) { this.log.warn(`[gateway] ${id} pairing code failed: ${e?.message ?? 'error'}`); }
          }
        } else {
          record.qrSeq += 1; record.qr = qr; record.state = 'qr';
          if (record.qrSeq > MAX_QR_REFRESHES) { this.log.info(`[gateway] ${id} pairing timed out`); await this.close(id, { erase: !record.wasRegistered }); }
          else this.tell(id, 'pairing');
        }
      }
      if (connection === 'open') {
        record.state = 'open'; record.qr = null; record.code = null; record.reconnects = 0; record.wasRegistered = true;
        record.jid = sock.user?.id ?? null; record.phone = (record.jid ?? '').split(':')[0].split('@')[0] || null; record.name = sock.user?.name ?? null;
        this.log.info(`[gateway] ${id} open`);
        this.tell(id, 'open');
      }
      if (connection === 'close') {
        const status = lastDisconnect?.error?.output?.statusCode;
        if (status === DisconnectReason.loggedOut) {
          const wasLinked = record.wasRegistered;
          await this.close(id, { erase: true, notify: wasLinked ? 'logged_out' : null, state: 'logged_out' });
        } else if (record.state === 'closed') {
          // closed on purpose
        } else if (record.reconnects >= MAX_RECONNECTS) {
          record.state = 'closed'; this.log.warn(`[gateway] ${id} gave up reconnecting`);
        } else {
          record.reconnects += 1;
          // 515 (restart required) is normal right after pairing; other drops back off.
          const delay = status === DisconnectReason.restartRequired ? 500 : Math.min(60_000, 2000 * 2 ** record.reconnects);
          record.state = 'starting';
          setTimeout(() => { if (this.sessions.get(id) === record && record.state === 'starting') this.open(id, { mode: record.mode, phone: record.phone_hint }).catch(() => { record.state = 'closed'; }); }, delay);
        }
      }
    });
  }

  /** Tells the app a new pairing code is ready or the link opened, so the open dialog re-reads once (no polling). */
  tell(id, event) { void Promise.resolve(this.onEvent?.(id, event)).catch(() => undefined); }

  async close(id, { erase, notify = null, state = 'closed' }) {
    const s = this.sessions.get(id);
    if (s) {
      s.state = state;
      const sock = s.sock; s.sock = null;
      try { sock?.end?.(undefined); } catch { /* already closed */ }
      if (erase) this.sessions.delete(id);
    }
    if (erase) { this.unopened.delete(id); await rm(this.dir(id), { recursive: true, force: true }).catch(() => undefined); }
    if (notify) await this.onEvent(id, notify).catch(() => undefined);
  }

  /** Unlinks the device at WhatsApp, then erases everything stored for it. */
  async logout(id) {
    if (!this.validId(id)) throw new GatewayFailure('bad_session', 400);
    const s = this.sessions.get(id);
    if (s?.sock && s.state === 'open') { try { await s.sock.logout(); } catch { /* the phone may already have unlinked it */ } }
    await this.close(id, { erase: true });
  }

  async groups(id, { refresh = false } = {}) {
    const s = this.sessions.get(id);
    if (!s) throw this.missing(id);
    if (s.state !== 'open' || !s.sock) throw new GatewayFailure('not_open', 409);
    if (!refresh && s.groups && Date.now() - s.groupsAt < GROUPS_TTL_MS) return s.groups;
    const all = await s.sock.groupFetchAllParticipating();
    const me = (s.jid ?? '').split(':')[0].split('@')[0];
    s.groups = Object.values(all).filter(g => GROUP_JID.test(g.id)).map(g => {
      const admin = (g.participants ?? []).some(p => (p.id ?? '').split(':')[0].split('@')[0] === me && (p.admin === 'admin' || p.admin === 'superadmin'));
      return { id: g.id, subject: String(g.subject ?? '').slice(0, 300), size: Number(g.size ?? g.participants?.length ?? 0), canSend: !g.announce || admin };
    });
    s.groupsAt = Date.now();
    return s.groups;
  }

  /** A channel from its invite code: its id and name. Posting works only for channels this number owns or admins. */
  async channel(id, invite) {
    const s = this.sessions.get(id);
    if (!s) throw this.missing(id);
    if (s.state !== 'open' || !s.sock) throw new GatewayFailure('not_open', 409);
    if (!INVITE.test(String(invite ?? ''))) throw new GatewayFailure('bad_channel', 400);
    const meta = await s.sock.newsletterMetadata('invite', invite).catch(() => null);
    if (!meta?.id || !CHANNEL_JID.test(meta.id)) throw new GatewayFailure('no_channel', 404);
    return { id: meta.id, name: String(meta.name ?? meta.thread_metadata?.name ?? '').slice(0, 300), subscribers: Number(meta.subscribers ?? 0) || 0 };
  }

  /** Whether a phone number is on WhatsApp, and its chat id. */
  async contact(id, phone) {
    const s = this.sessions.get(id);
    if (!s) throw this.missing(id);
    if (s.state !== 'open' || !s.sock) throw new GatewayFailure('not_open', 409);
    const digits = String(phone ?? '').replace(/\D/g, '');
    if (!/^[1-9][0-9]{6,14}$/.test(digits)) throw new GatewayFailure('bad_phone', 400);
    const [hit] = (await s.sock.onWhatsApp(`${digits}@s.whatsapp.net`).catch(() => [])) ?? [];
    return hit?.exists ? { id: `${digits}@s.whatsapp.net`, exists: true } : { id: null, exists: false };
  }

  /** One message to a group, a channel or a contact, paced. Returns the WhatsApp message id; repeated keys return the first send. */
  async send(id, { idempotencyKey, groupId, text, image }) {
    const s = this.sessions.get(id);
    if (!s) throw this.missing(id);
    const kind = GROUP_JID.test(groupId) ? 'group' : CHANNEL_JID.test(groupId) ? 'channel' : CONTACT_JID.test(groupId) ? 'contact' : null;
    if (!kind) throw new GatewayFailure('bad_group', 400);
    if (typeof idempotencyKey !== 'string' || idempotencyKey.length < 8 || idempotencyKey.length > 100) throw new GatewayFailure('bad_key', 400);
    return s.sent.once(idempotencyKey, async () => {
      if (s.state !== 'open' || !s.sock) throw new GatewayFailure('not_open', 409);
      let buffer = null;
      if (image) {
        buffer = Buffer.from(String(image.base64 ?? ''), 'base64');
        if (!buffer.length || buffer.length > 6_000_000) throw new GatewayFailure('too_large', 413);
      }
      if (kind === 'group') {
        const known = await this.groups(id);
        if (!known.some(g => g.id === groupId && g.canSend)) throw new GatewayFailure('not_in_group', 403);
      } else if (kind === 'contact') {
        const [hit] = (await s.sock.onWhatsApp(groupId).catch(() => [])) ?? [];
        if (!hit?.exists) throw new GatewayFailure('not_on_whatsapp', 404);
      }
      try {
        return await s.pacer.run(async () => {
          if (s.state !== 'open' || !s.sock) throw new GatewayFailure('not_open', 409);
          // A short typing indicator, like a person composing the post (channels have none).
          if (kind !== 'channel') await s.sock.sendPresenceUpdate('composing', groupId).catch(() => undefined);
          await new Promise(r => setTimeout(r, Math.min(2500, 300 + String(text ?? '').length * 8)));
          const sent = await s.sock.sendMessage(groupId, buffer ? { image: buffer, caption: String(text ?? '') } : { text: String(text ?? '') });
          if (kind !== 'channel') await s.sock.sendPresenceUpdate('paused', groupId).catch(() => undefined);
          const messageId = sent?.key?.id;
          if (!messageId) throw new GatewayFailure('no_receipt', 502);
          return { messageId };
        });
      } catch (e) { if (e instanceof BusyError) throw new GatewayFailure('busy', 429); throw e; }
    }, () => writeFile(s.sentPath, JSON.stringify(s.sent)).catch(() => undefined));
  }
}
