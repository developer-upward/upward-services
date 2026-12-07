// Request signing shared by the app and the gateway: HMAC-SHA256(secret, `${ts}.${METHOD}.${pathAndQuery}.${sha256hex(body)}`).
// src/lib/companion/whatsapp-gateway.server.ts implements the same scheme; whatsapp-gateway.test.ts checks they agree.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const MAX_SKEW_MS = 5 * 60_000;

export function signRequest(secret, timestamp, method, path, body) {
  const digest = createHash('sha256').update(body).digest('hex');
  return createHmac('sha256', secret).update(`${timestamp}.${String(method).toUpperCase()}.${path}.${digest}`).digest('hex');
}

export function verifyRequest(secret, { timestamp, signature, method, path, body }, now = Date.now()) {
  if (!timestamp || !signature || !/^\d{10,16}$/.test(timestamp) || !/^[0-9a-f]{64}$/.test(signature)) return false;
  if (Math.abs(now - Number(timestamp)) > MAX_SKEW_MS) return false;
  const expected = Buffer.from(signRequest(secret, timestamp, method, path, body), 'hex');
  const given = Buffer.from(signature, 'hex');
  return expected.length === given.length && timingSafeEqual(expected, given);
}
