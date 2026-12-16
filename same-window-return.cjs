// Brings a sign-in back when the browser blocked the pop-up and the app used its own tab instead.
//
// Every callback page here finishes with `window.opener.postMessage(outcome, origin); window.close()`. With no opener that
// strands the person on a blank page. The app starts such a sign-in with `same_window=<one-time value>` and
// `same_window_origin=<its own https origin>`; this module remembers both in a short-lived cookie and, on the callback page,
// supplies an `opener` whose postMessage takes the tab to `<origin>/oauth/return#r=...` instead (src/lib/same-tab-sign-in.ts).
// A real pop-up is untouched. Nothing is logged, and the outcome travels only in the URL fragment.
//
// Mount it once, right after `const app = express()` and before every route:
//   require('./same-window-return.cjs').installSameWindowReturn(app);

const COOKIE = 'same_window_return';
const MAX_AGE_SECONDS = 600;
const NONCE = /^[A-Za-z0-9-]{16,64}$/;

/** An exact https origin, or null. */
function httpsOrigin(value) {
  try {
    const url = new URL(String(value));
    return url.protocol === 'https:' && url.origin === String(value) ? url.origin : null;
  } catch { return null; }
}

function readCookie(header) {
  const raw = String(header || '').split(/;\s*/).find((part) => part.startsWith(`${COOKIE}=`));
  if (!raw) return null;
  try {
    const { o, n } = JSON.parse(Buffer.from(raw.slice(COOKIE.length + 1), 'base64url').toString('utf8'));
    return httpsOrigin(o) && NONCE.test(n) ? { o, n } : null;
  } catch { return null; }
}

/** Adds one Set-Cookie when the headers go out, so a route that sets its own cookies cannot drop it. */
function addCookie(res, value, maxAge) {
  const cookie = `${COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=None`;
  const writeHead = res.writeHead;
  res.writeHead = function (...args) {
    res.writeHead = writeHead;
    const before = res.getHeader('Set-Cookie');
    res.setHeader('Set-Cookie', [...(before === undefined ? [] : [].concat(before)), cookie]);
    return writeHead.apply(res, args);
  };
}

const json = (value) => JSON.stringify(value).replace(/</g, '\\u003c');

/** Browser code. `failed` also goes back by itself: that page has no outcome to post. */
function returnScript({ o, n }, failed) {
  return `<script>(function(){if(window.opener)return;var c=${json({ o, n })},gone=false;function go(m){if(gone)return;gone=true;var b=unescape(encodeURIComponent(JSON.stringify({m:m,n:c.n,t:null})));location.replace(c.o+"/oauth/return#r="+btoa(b).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,""));}Object.defineProperty(window,"opener",{configurable:true,value:{closed:false,postMessage:function(m,t){t=t&&typeof t==="object"?t.targetOrigin:t;if(t!==c.o&&t!=="*")return;if(typeof m==="string"){try{m=JSON.parse(m)}catch(e){m={status:"error",message:m}}}go(m);}}});window.close=function(){};${failed ? 'go({status:"error"});' : ''}})();</script>`;
}

/** Puts the script before every other script, without pushing the doctype out of first place. */
function inject(html, script) {
  const doctype = /^\s*<!doctype[^>]*>/i.exec(html);
  const at = doctype ? doctype[0].length : 0;
  return html.slice(0, at) + script + html.slice(at);
}

function installSameWindowReturn(app) {
  // The app asks this before it uses its own tab, so an older deployment is never relied on.
  app.get('/login/same-window', (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');
    res.json({ sameWindow: true });
  });

  app.use((req, res, next) => {
    // Apple answers with a form POST to its callback; everything else is a GET.
    const postedCallback = req.method === 'POST' && /\/callback$/.test(req.path);
    if (req.method !== 'GET' && !postedCallback) return next();
    const query = new URL(req.originalUrl || req.url, 'http://localhost').searchParams;
    const nonce = query.get('same_window');
    const origin = httpsOrigin(query.get('same_window_origin'));
    if (req.method === 'GET' && nonce && NONCE.test(nonce) && origin) {
      addCookie(res, Buffer.from(JSON.stringify({ o: origin, n: nonce })).toString('base64url'), MAX_AGE_SECONDS);
      return next();
    }
    const pending = readCookie(req.headers.cookie);
    if (!pending) return next();
    const send = res.send.bind(res);
    res.send = function (body) {
      const text = typeof body === 'string';
      const posts = text && body.includes('postMessage');
      const failed = res.statusCode >= 400 && /callback|send-token/.test(req.path);
      if (!posts && !failed) return send(body);
      res.send = send;
      addCookie(res, '', 0);
      const script = returnScript(pending, !posts);
      if (posts) return send(inject(body, script));
      res.type('html');
      return send(`<!doctype html><meta charset="utf-8"><title>Taking you back</title>${script}<p>The sign-in did not finish. You can go back and try again.</p>`);
    };
    next();
  });
}

module.exports = { installSameWindowReturn };
