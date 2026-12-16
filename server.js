require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const companion = require('@uppy/companion');
const formidable = require('formidable');
const fs = require('fs/promises');
const fsSync = require('fs'); // For fs.createReadStream
const fetch = require('node-fetch');
const { randomUUID } = require('crypto');
const path = require('path');
const cors = require('cors');
// Google Calendar
const { google } = require('googleapis');
const jwt = require('jsonwebtoken');
// IPX
const { createIPX, ipxFSStorage, ipxHttpStorage, createIPXNodeServer } = require('ipx');
const axios = require('axios');
const dns = require('dns').promises;
const { encrypt } = require('./encryption');


// AWS SDK v3
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');


// Wasabi Config
const WASABI_BUCKET = process.env.WASABI_BUCKET;
const WASABI_REGION = process.env.WASABI_REGION;
const WASABI_ENDPOINT = process.env.WASABI_ENDPOINT;
const WASABI_KEY = process.env.WASABI_KEY;
const WASABI_SECRET = process.env.WASABI_SECRET;

// Mux Config
const MUX_TOKEN_ID = process.env.MUX_TOKEN_ID;
const MUX_TOKEN_SECRET = process.env.MUX_TOKEN_SECRET;

const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdir(UPLOAD_DIR, { recursive: true }).catch(() => { });

// S3: Wasabi (SDK v3)
const s3 = new S3Client({
  endpoint: WASABI_ENDPOINT,
  region: WASABI_REGION,
  credentials: {
    accessKeyId: WASABI_KEY,
    secretAccessKey: WASABI_SECRET
  },
  forcePathStyle: true // Important for Wasabi
});

const isVideoOrAudio = mimetype =>
  mimetype && (
    mimetype.startsWith('video/') ||
    mimetype.startsWith('audio/') ||
    mimetype === 'application/mp4'
  );

// ---- Streaming upload helpers

async function uploadToWasabi({ filepath, wasabiKey, mimetype, wasabiConfig }) {
  const fileStream = fsSync.createReadStream(filepath);
  
  // Create specific client for this upload
  const client = createS3Client(wasabiConfig);

  const command = new PutObjectCommand({
    Bucket: wasabiConfig.bucket,
    Key: wasabiKey,
    ContentType: mimetype || 'application/octet-stream',
    ACL: 'public-read'
  });

  const url = await getSignedUrl(client, command, { expiresIn: 600 });

  const resp = await fetch(url, {
    method: 'PUT',
    headers: {
      'Content-Type': mimetype || 'application/octet-stream',
      'x-amz-acl': 'public-read'
    },
    body: fileStream
  });

  if (!resp.ok) {
    const msg = await resp.text();
    throw new Error(`Wasabi PUT failed: ${resp.status} - ${msg}`);
  }
  
  // Construct URL based on the config endpoint/bucket
  // Removing 'https://' from endpoint to construct standard path style if needed, 
  // or just use standard Wasabi format if endpoint is standard.
  // Defaulting to standard structure:
  const regionStr = wasabiConfig.region ? `.${wasabiConfig.region}` : '';
  // Check if endpoint is custom or standard wasabi
  if (wasabiConfig.endpoint.includes('wasabisys.com')) {
     return `https://${wasabiConfig.bucket}.s3${regionStr}.wasabisys.com/${wasabiKey}`;
  } else {
     // Fallback for custom endpoints (though Wasabi usually follows above)
     return `${wasabiConfig.endpoint}/${wasabiConfig.bucket}/${wasabiKey}`;
  }
}

async function uploadToMux({ filepath, mimetype, originalFilename, tokenId, tokenSecret }) {
  const external_id = randomUUID();

  // Ensure we have valid credentials (either default or private)
  if (!tokenId || !tokenSecret) {
    throw new Error("Mux Credentials are missing (ID or Secret is null)");
  }

  const response = await fetch('https://api.mux.com/video/v1/uploads', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      // USE PASSED CREDENTIALS
      'Authorization': 'Basic ' + Buffer.from(`${tokenId}:${tokenSecret}`).toString('base64')
    },
    body: JSON.stringify({
      new_asset_settings: {
        playback_policies: ['public'],
        passthrough: originalFilename,
        meta: { external_id },
        master_access: "temporary"
      }
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`MUX upload create failed: ${response.status}: ${text}`);
  }
  const json = await response.json();
  const upload_url = json.data.url;
  const upload_id = json.data.id;

  const fileStream = fsSync.createReadStream(filepath);

  const uploadResp = await fetch(upload_url, {
    method: 'PUT',
    headers: {
      'Content-Type': mimetype || 'application/octet-stream',
      'Origin': '*'
    },
    body: fileStream
  });
  if (!uploadResp.ok) {
    const text = await uploadResp.text();
    throw new Error(`MUX upload PUT failed: ${uploadResp.status}: ${text}`);
  }

  return {
    mux_upload_id: upload_id,
    upload_url,
    external_id
  };
}

// ---- Express Setup

const app = express();

// ---- Security hardening (CASA): safe, header-only changes ------------------------------------------
// Do not advertise the framework.
app.disable('x-powered-by');
// Render (behind Cloudflare) terminates TLS, so Express must trust the proxy to know the request was HTTPS.
// Only req.protocol / req.secure / req.ip change; nothing in this file builds URLs from them.
app.set('trust proxy', 1);
// HSTS: browsers must use HTTPS for this host from now on. The service only answers on HTTPS.
app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});

// ---- Sign-in in the same tab when pop-ups are blocked -------------------------------------------------------
// When the browser refuses the sign-in window, the app uses its own tab and this sends it back with the result.
// Must stay above every sign-in route. Pop-up sign-ins are not changed. Check: GET /login/same-window
require('./same-window-return.cjs').installSameWindowReturn(app);

// ---- Cancelled sign-ins -------------------------------------------------------------------------------------
// A provider that the person cancels on comes back with ?error=... and no code. Say so in plain words instead of
// trying the missing code (which showed "Request failed with status code 401"). Returns null when a code arrived.
function signInProblem(params) {
  const { code, error } = params || {};
  if (error) return /denied|cancel/i.test(String(error)) ? 'Sign-in was cancelled.' : 'The sign-in did not finish. Please try again.';
  return code ? null : 'The sign-in did not finish. Please try again.';
}

// ---- WhatsApp gateway (Socializer → WhatsApp groups) --------------------------------------------------------
// Signed API for the app at /whatsapp-gateway. Mounted before the body parser, session and Companion middleware so
// the signed body arrives untouched and no session cookie is set. Off (503) until WHATSAPP_GATEWAY_SECRET is set.
require('./whatsapp-gateway/mount.cjs').mountWhatsAppGateway(app);

app.use(cors({ origin: '*', credentials: false }));
// Modified Body Parser to save the raw buffer for Facebook Webhook verification
app.use(bodyParser.json({ 
  limit: '50mb',
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));


app.use(session({
  secret: process.env.COMPANION_SECRET,
  resave: false,
  saveUninitialized: true,
  cookie: {
    // 'auto' = Secure whenever the request arrived over HTTPS (needs `trust proxy`, set above). Unlike `true`, it
    // can never stop the cookie from being set if proxy detection fails, so the OAuth flows keep working.
    secure: 'auto',
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

const options = {
  providerOptions: {
    drive: {
      key: process.env.GOOGLE_KEY,
      secret: process.env.GOOGLE_SECRET
    },
    dropbox: {
      key: process.env.DROPBOX_KEY,
      secret: process.env.DROPBOX_SECRET
    },
    onedrive: {
      key: process.env.ONEDRIVE_KEY,
      secret: process.env.ONEDRIVE_SECRET
    }
  },
  server: {
    host: process.env.COMPANION_DOMAIN,
    protocol: 'https'
  },
  filePath: '/tmp',
  secret: process.env.COMPANION_SECRET,
  debug: true,
  uploadUrls: ['.*']
};

// Optional CORS allow-list for Uppy Companion. By default Companion answers ANY origin with credentials allowed
// (it reflects the caller's Origin). Set COMPANION_CORS_ORIGINS in Render to restrict it, for example:
//   COMPANION_CORS_ORIGINS=https://upward.page,*.upward.page,https://www.customer-site.com
// Entries are exact origins or "*.domain.com" wildcards (https only). When the variable is empty or unset nothing
// changes, so deploying this file alone cannot break uploads.
function parseCorsOrigins(value) {
  const entries = String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!entries.length) return null;
  return entries.map((entry) => {
    if (entry.startsWith('*.')) {
      const domain = entry.slice(2).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return new RegExp('^https://([a-z0-9-]+\\.)*' + domain + '$', 'i');
    }
    return entry;
  });
}
const corsOrigins = parseCorsOrigins(process.env.COMPANION_CORS_ORIGINS);
if (corsOrigins) options.corsOrigins = corsOrigins;

const { app: companionApp } = companion.app(options);
app.use(companionApp);

app.options('/upload', (req, res) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Methods', 'GET, OPTIONS, POST');
  res.set('Access-Control-Allow-Headers', 'Content-Type');
  res.status(204).end();
});

async function getMuxCredentials(memberUniqueId) {
  // 1. Initialize with Default Environment Variables
  let credentials = {
    id: MUX_TOKEN_ID,
    secret: MUX_TOKEN_SECRET
  };

  // If no member ID is provided, strictly use defaults
  if (!memberUniqueId) return credentials;

  // try {
  //   // 2. Always query the API
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_mux_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member_unique_id: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
      
  //     // Bubble responses usually nest data inside a "response" object.
  //     // We handle both flat structure and nested structure just in case.
  //     const data = json.response || json;

  //     // 3. Check the flag
  //     // Convert to boolean in case it comes as string "true"
  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       // Only override if the new keys actually exist
  //       if (data.mux_token_id && data.mux_token_secret) {
  //         credentials.id = data.mux_token_id;
  //         credentials.secret = data.mux_token_secret;
  //       } else {
  //         console.warn(`[Mux Auth] Private Label requested for ${memberUniqueId} but keys missing. Using default.`);
  //       }
  //     } 
  //     // If private_labelled is false, we simply do nothing and return the `credentials` object (which holds defaults)
  //   }
  // } catch (error) {
  //   console.error(`[Mux Auth] API check failed for ${memberUniqueId}:`, error.message);
  //   // On error, we silently fall back to defaults
  // }

  return credentials;
}

async function getWasabiCredentials(memberUniqueId) {
  // 1. Default Configuration
  let config = {
    bucket: process.env.WASABI_BUCKET,
    region: process.env.WASABI_REGION,
    endpoint: process.env.WASABI_ENDPOINT,
    accessKeyId: process.env.WASABI_KEY,
    secretAccessKey: process.env.WASABI_SECRET
  };

  if (!memberUniqueId) return config;

  // try {
  //   // 2. Query API
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_wasabi_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member_unique_id: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     // 3. Check flag
  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.bucket_key && data.bucket_secret && data.bucket_name) {
  //         config.bucket = data.bucket_name;
  //         // Ensure endpoint has protocol
  //         let ep = data.bucket_endpoint;
  //         if (ep && !ep.startsWith('http')) ep = `https://${ep}`;
          
  //         config.endpoint = ep;
  //         config.region = data.bucket_region;
  //         config.accessKeyId = data.bucket_key;
  //         config.secretAccessKey = data.bucket_secret;
  //       } else {
  //         console.warn(`[Wasabi Auth] Private Label requested for ${memberUniqueId} but keys missing. Using default.`);
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Wasabi Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return config;
}

// Helper to create a client based on specific credentials
function createS3Client(config) {
  return new S3Client({
    endpoint: config.endpoint,
    region: config.region,
    credentials: {
      accessKeyId: config.accessKeyId,
      secretAccessKey: config.secretAccessKey
    },
    forcePathStyle: true
  });
}


app.post('/upload', (req, res) => {
  const form = new formidable.IncomingForm({
    multiples: false,
    uploadDir: UPLOAD_DIR,
    keepExtensions: true,
    maxFileSize: 2 * 1024 * 1024 * 1024
  });

  req.on('aborted', () => { /* ... */ });

  form.parse(req, async (err, fields, files) => {
    if (err) { /* ... handle error ... */ return; }
    
    try {
      const uploaded = (files.file && files.file[0]) || files[Object.keys(files)[0]][0];
      const { filepath, originalFilename, mimetype, size } = uploaded;
      const timestamp = Date.now();
      const safeName = originalFilename.replace(/[^\w.\-]/g, '_');

      // 1. Extract Member ID
      const memberUniqueId = Array.isArray(fields.member_unique_id) 
        ? fields.member_unique_id[0] 
        : fields.member_unique_id;

      let result = {};
      
      if (isVideoOrAudio(mimetype)) {
        // --- MUX LOGIC ---
        const muxCreds = await getMuxCredentials(memberUniqueId);
        result = await uploadToMux({ 
          filepath, 
          mimetype, 
          originalFilename,
          tokenId: muxCreds.id,
          tokenSecret: muxCreds.secret
        });
      } else {
        // --- WASABI LOGIC ---
        const wasabiConfig = await getWasabiCredentials(memberUniqueId);
        const wasabiKey = `${timestamp}_${safeName}`;
        
        // Pass the dynamic config
        const url = await uploadToWasabi({ 
          filepath, 
          wasabiKey, 
          mimetype, 
          wasabiConfig 
        });
        result = { wasabi_url: url };
      }

      await fs.unlink(filepath).catch(() => { });

      res.status(200).json({
        ok: true,
        filename: originalFilename,
        mimetype,
        size,
        ...result
      });
    } catch (e) {
      console.error('Upload error:', e);
      res.status(500).json({ error: e.message });
    }
  });
});

///////////////////////////////////////////////////
////////     Wasabi Presign Upload    /////////////
///////////////////////////////////////////////////

app.options('/wasabi_presign_upload', (req, res) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.set('Access-Control-Allow-Headers', 'Content-Type, Accept');
  res.status(204).end();
});

app.post('/wasabi_presign_upload', express.json(), async (req, res) => {
  // Extract member_unique_id from body
  const { file_name, folder_structure, mimetype, member_unique_id } = req.body;
  
  if (!file_name || typeof file_name !== "string" || !folder_structure || typeof folder_structure !== "string") {
    return res.status(400).json({ error: 'file_name and folder_structure required' });
  }

  // Get Dynamic Credentials
  const wasabiConfig = await getWasabiCredentials(member_unique_id);
  
  // Create Dynamic Client
  const client = createS3Client(wasabiConfig);

  let folder = folder_structure.replace(/^\/+/, '');
  if (folder && !folder.endsWith('/')) folder += '/';

  const key = `${folder}${file_name}`;
  const contentType = mimetype || 'application/octet-stream';

  const command = new PutObjectCommand({
    Bucket: wasabiConfig.bucket,
    Key: key,
    ContentType: contentType,
    ACL: 'public-read'
  });

  try {
    const uploadUrl = await getSignedUrl(client, command, { expiresIn: 300 });
    
    // Construct File URL dynamically based on the bucket used
    const regionStr = wasabiConfig.region ? `.${wasabiConfig.region}` : '';
    let fileUrl;
    
    if (wasabiConfig.endpoint.includes('wasabisys.com')) {
       fileUrl = `https://${wasabiConfig.bucket}.s3${regionStr}.wasabisys.com/${key}`;
    } else {
       fileUrl = `${wasabiConfig.endpoint}/${wasabiConfig.bucket}/${key}`;
    }

    res.set('Access-Control-Allow-Origin', '*');
    res.json({ uploadUrl, fileUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});



///////////////////////////////////////////////////
///////////    Google Calendar    /////////////////
///////////////////////////////////////////////////

// ==== CONFIGURATION ====

const CONFIG_GOOGLE_CALENDAR = {
  DEFAULT_CLIENT_ID: process.env.GOOGLE_CALENDAR_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.GOOGLE_CALENDAR_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '5m',
  COOKIE_NAME: 'google_auth_state',
  SCOPES: [
    'https://www.googleapis.com/auth/calendar'
  ]
};

// Helper: Get Dynamic Google Calendar Credentials & Domain
async function getGoogleCalendarCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_GOOGLE_CALENDAR.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_GOOGLE_CALENDAR.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_GOOGLE_CALENDAR.DEFAULT_DOMAIN}/login/google/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   // Note: Assuming the API endpoint follows the naming convention
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_google_calendar_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/google/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Google Calendar Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== STATE UTILS ====
function generateStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_GOOGLE_CALENDAR.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_CALENDAR.TOKEN_EXPIRY });
}
function verifyStateToken(token) {
  try {
    // Returns { origin, memberUniqueId }
    return jwt.verify(token, CONFIG_GOOGLE_CALENDAR.JWT_SECRET);
  } catch (err) {
    return null;
  }
}

// ==== LOGIN ENDPOINT ====
app.get('/login/google/calendar', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Config to see where this user SHOULD be
  const creds = await getGoogleCalendarCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/google/calendar?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateStateToken(origin, member_unique_id);
  res.cookie(CONFIG_GOOGLE_CALENDAR.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 5 * 60 * 1000 // 5 minutes
  });

  // 4. Create Dynamic OAuth Client
  const dynamicOauth2Client = new google.auth.OAuth2(
    creds.clientId,
    creds.clientSecret,
    creds.redirectUri
  );

  const url = dynamicOauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: false,
    scope: CONFIG_GOOGLE_CALENDAR.SCOPES
  });
  res.redirect(url);
});

// ==== CALLBACK ENDPOINT ====
app.get('/login/google/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GOOGLE_CALENDAR.COOKIE_NAME];
  
  const decodedState = verifyStateToken(stateToken);
  res.clearCookie(CONFIG_GOOGLE_CALENDAR.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials
    const creds = await getGoogleCalendarCredentials(memberUniqueId);

    // 2. Create Dynamic Client
    const dynamicOauth2Client = new google.auth.OAuth2(
      creds.clientId,
      creds.clientSecret,
      creds.redirectUri
    );

    const { tokens } = await dynamicOauth2Client.getToken(code);

    const refresh_token = tokens.refresh_token || null;
    const access_token = tokens.access_token || null;
    const expires_in = tokens.expiry_date
      ? Math.floor((tokens.expiry_date - Date.now()) / 1000)
      : null;

    const infoForJwt = {
      refresh_token,
      access_token,
      expires_in
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_GOOGLE_CALENDAR.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Calendar Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-google-calendar';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('googleCalendarRefreshToken', token);
              localStorage.setItem('googleCalendarAuthOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #4285F4; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ("" + error.message).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Calendar Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-calendar',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== TOKEN INFO VERIFICATION ENDPOINT ====
app.get('/login/tokeninfo/calendar', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_GOOGLE_CALENDAR.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    res.json({
      refresh_token: decoded.refresh_token,
      access_token: decoded.access_token,
      expires_in: decoded.expires_in,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
////////////            Zoom        ///////////////
///////////////////////////////////////////////////

const CONFIG_ZOOM = {
  // These serve as defaults
  DEFAULT_CLIENT_ID: process.env.ZOOM_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.ZOOM_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN, // e.g., services.upward.page
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '5m',
  COOKIE_NAME: 'zoom_auth_state',
  COOKIE_NAME_V2: 'zoom_auth_state_v2' // Distinct cookie for V2 flow
};

// Helper: Get Dynamic Zoom Credentials & Domain
async function getZoomCredentials(memberUniqueId, version) {
  let credentials = {
    clientId: CONFIG_ZOOM.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_ZOOM.DEFAULT_CLIENT_SECRET,
    // Default redirect URI based on env domain
    redirectUri: `https://${CONFIG_ZOOM.DEFAULT_DOMAIN}/login/zoom/callback`
  };

  if (!memberUniqueId) return credentials;

  // var app_version = ""
  // if(version){
  //   app_version = version;
  // }

  // try {
  //   const response = await fetch(`https://upward.page${app_version}/api/1.1/wf/get_zoom_credentials`, {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.zoom_client_id && data.zoom_client_secret) {
  //         credentials.clientId = data.zoom_client_id;
  //         credentials.clientSecret = data.zoom_client_secret;
  //       }
        
  //       // Check for dynamic domain
  //       if (data.companion_domain) {
  //          // Ensure no protocol is included in the DB field, or strip it if present
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/zoom/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Zoom Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// STATE TOKEN GENERATION/VERIFY
function generateZoomStateToken(origin, memberUniqueId, version) {
  return jwt.sign({ origin, memberUniqueId, version }, CONFIG_ZOOM.JWT_SECRET, { expiresIn: CONFIG_ZOOM.TOKEN_EXPIRY });
}
function verifyZoomStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_ZOOM.JWT_SECRET);
  } catch (err) {
    return null;
  }
}

///////////////////////////////////////////////////
////////////     ORIGINAL FLOW (V1)     ///////////
///////////////////////////////////////////////////

// STEP 1: Start OAuth (Dynamic Scope Handler)
app.get('/login/zoom', async (req, res) => {
  const { origin, member_unique_id, recap, version } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Credentials + Dynamic Redirect URI
  const creds = await getZoomCredentials(member_unique_id, version);

  // 2. Encode member_unique_id into state
  const stateToken = generateZoomStateToken(origin, member_unique_id, version);

  res.cookie(CONFIG_ZOOM.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 300000, // 5 min
  });

  // 3. Define Dynamic Scopes based on your exact dashboard settings
  let scopes = '';

  if (recap === 'true') {
    scopes = [
      'meeting:write:meeting:admin',
      'user:read:user:admin',
      'cloud_recording:read:list_user_recordings:admin',
      'cloud_recording:read:recording:admin',
      'meeting:read:summary:admin'
    ].join(' '); 
  } else {
    scopes = [
      'meeting:write:meeting:admin',
      'user:read:user:admin'
    ].join(' ');
  }

  // 4. Construct the clean authorize URL with the dynamic scopes
  const authorizeUrl = `https://zoom.us/oauth/authorize?` +
    `response_type=code` +
    `&client_id=${encodeURIComponent(creds.clientId)}` +
    `&redirect_uri=${encodeURIComponent(creds.redirectUri)}` +
    `&scope=${encodeURIComponent(scopes)}` + 
    `&state=${encodeURIComponent(stateToken)}`;

  console.log(`[Zoom OAuth] Redirecting with scopes: ${scopes}`);
  res.redirect(authorizeUrl);
});


// STEP 2: OAuth2 Callback (With Encryption)
app.get('/login/zoom/callback', async (req, res) => {
  const { code, state, error, error_description } = req.query;
  const cookieState = req.cookies[CONFIG_ZOOM.COOKIE_NAME];
  
  const decodedState = verifyZoomStateToken(cookieState);
  res.clearCookie(CONFIG_ZOOM.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send('Missing or invalid state token');
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;
  const version = decodedState.version;

  if (state) {
    const checkState = verifyZoomStateToken(state);
    if (!checkState || checkState.origin !== origin) {
      return res.status(400).send('Invalid state parameter');
    }
  }

  if (error) {
    const safeMsg = signInProblem(req.query);
    return res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-zoom-auth',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body><p>Authentication failed. Closing...</p></body>
      </html>
    `);
  }

  try {
    const creds = await getZoomCredentials(memberUniqueId, version);

    const tokenEndpoint = 'https://zoom.us/oauth/token';
    const basicHeader = Buffer.from(`${creds.clientId}:${creds.clientSecret}`).toString('base64');

    const tokenResp = await fetch(`${tokenEndpoint}?grant_type=authorization_code&code=${encodeURIComponent(code)}&redirect_uri=${encodeURIComponent(creds.redirectUri)}`, {
      method: 'POST',
      headers: {
        'Authorization': `Basic ${basicHeader}`,
        'Content-Type': 'application/x-www-form-urlencoded'
      }
    });

    const tokenRaw = await tokenResp.text();
    let tokenObj;
    try { tokenObj = JSON.parse(tokenRaw); }
    catch (e) { throw new Error("Token response was not JSON: " + tokenRaw.slice(0, 100)); }

    if (tokenObj.error) {
      throw new Error(`Token error: ${tokenObj.error} - ${tokenObj.reason || ''}`);
    }

    // Encrypt the refresh token using your Bubble API
    const raw_refresh_token = tokenObj.refresh_token || null;
    let refresh_token = null;
    if (raw_refresh_token) {
      refresh_token = await encrypt(raw_refresh_token);
    }
    
    const refresh_token_expires_in = tokenObj.refresh_token_expires_in || null;

    let email = null, name = null, picture = null;
    if (tokenObj.access_token) {
      try {
        const meResp = await fetch('https://api.zoom.us/v2/users/me', {
          method: 'GET',
          headers: { 'Authorization': 'Bearer ' + tokenObj.access_token }
        });
        if (meResp.ok) {
          const meData = await meResp.json();
          email = meData.email || null;
          name = meData.first_name && meData.last_name ? (meData.first_name + ' ' + meData.last_name) : (meData.first_name || meData.last_name) || meData.id || null;
          picture = meData.pic_url || null;
        }
      } catch (_) { }
    }

    const infoForJwt = {
      refresh_token, refresh_token_expires_in, email, name, picture
    };
    const loginToken = jwt.sign(infoForJwt, CONFIG_ZOOM.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Zoom Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-zoom-auth';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('zoomRefreshToken', token);
              localStorage.setItem('zoomAuthOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #2D8CFF; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (e) {
    const safeMsg = ('' + e.message).replace(/'/g, "\\'");
    console.error("Zoom oauth2 callback error:", e);
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-zoom-auth',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body><p>Authentication failed. Closing window...</p></body>
      </html>
    `);
  }
});

// STEP 3: Verify JWT (Returns Encrypted Token)
app.get('/login/tokeninfo/zoom', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_ZOOM.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    
    res.json({
      refresh_token: decoded.refresh_token,
      refresh_token_expires_in: decoded.refresh_token_expires_in,
      email: decoded.email,
      name: decoded.name,
      picture: decoded.picture,
      failed: false
    });
  } catch (err) {
    console.error("Tokeninfo/zoom error:", err);
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
////////////     ALTERNATIVE FLOW (V2)  ///////////
////////////     (No Encryption)        ///////////
///////////////////////////////////////////////////

// STEP 1 (V2): Start OAuth
app.get('/login/zoom/v2', async (req, res) => {
  const { origin, member_unique_id, recap, version } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Credentials + Dynamic Redirect URI
  const creds = await getZoomCredentials(member_unique_id, version);
  
  // Route the OAuth redirect to the V2 callback
  creds.redirectUri = creds.redirectUri.replace('/login/zoom/callback', '/login/zoom/callback/v2');

  // 2. Encode member_unique_id into state
  const stateToken = generateZoomStateToken(origin, member_unique_id, version);

  res.cookie(CONFIG_ZOOM.COOKIE_NAME_V2, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 300000, // 5 min
  });

  // 3. Define Dynamic Scopes
  let scopes = '';
  if (recap === 'true') {
    scopes = [
      'meeting:write:meeting:admin',
      'user:read:user:admin',
      'cloud_recording:read:list_user_recordings:admin',
      'cloud_recording:read:recording:admin',
      'meeting:read:summary:admin'
    ].join(' ');
  } else {
    scopes = [
      'meeting:write:meeting:admin',
      'user:read:user:admin'
    ].join(' ');
  }

  // 4. Construct authorize URL
  const authorizeUrl = `https://zoom.us/oauth/authorize?` +
    `response_type=code` +
    `&client_id=${encodeURIComponent(creds.clientId)}` +
    `&redirect_uri=${encodeURIComponent(creds.redirectUri)}` +
    `&scope=${encodeURIComponent(scopes)}` + 
    `&state=${encodeURIComponent(stateToken)}`;

  console.log(`[Zoom OAuth V2] Redirecting with scopes: ${scopes}`);
  res.redirect(authorizeUrl);
});


// STEP 2 (V2): OAuth2 Callback (RAW/UNENCRYPTED Refresh Token)
app.get('/login/zoom/callback/v2', async (req, res) => {
  const { code, state, error, error_description } = req.query;
  const cookieState = req.cookies[CONFIG_ZOOM.COOKIE_NAME_V2];
  
  const decodedState = verifyZoomStateToken(cookieState);
  res.clearCookie(CONFIG_ZOOM.COOKIE_NAME_V2);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send('Missing or invalid state token');
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;
  const version = decodedState.version;

  if (state) {
    const checkState = verifyZoomStateToken(state);
    if (!checkState || checkState.origin !== origin) {
      return res.status(400).send('Invalid state parameter');
    }
  }

  if (error) {
    const safeMsg = signInProblem(req.query);
    return res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-zoom-auth',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body><p>Authentication failed. Closing...</p></body>
      </html>
    `);
  }

  try {
    const creds = await getZoomCredentials(memberUniqueId, version);
    // Ensure routing matches the v2 endpoint path
    creds.redirectUri = creds.redirectUri.replace('/login/zoom/callback', '/login/zoom/callback/v2');

    const tokenEndpoint = 'https://zoom.us/oauth/token';
    const basicHeader = Buffer.from(`${creds.clientId}:${creds.clientSecret}`).toString('base64');

    const tokenResp = await fetch(`${tokenEndpoint}?grant_type=authorization_code&code=${encodeURIComponent(code)}&redirect_uri=${encodeURIComponent(creds.redirectUri)}`, {
      method: 'POST',
      headers: {
        'Authorization': `Basic ${basicHeader}`,
        'Content-Type': 'application/x-www-form-urlencoded'
      }
    });

    const tokenRaw = await tokenResp.text();
    let tokenObj;
    try { tokenObj = JSON.parse(tokenRaw); }
    catch (e) { throw new Error("Token response was not JSON: " + tokenRaw.slice(0, 100)); }

    if (tokenObj.error) {
      throw new Error(`Token error: ${tokenObj.error} - ${tokenObj.reason || ''}`);
    }

    // DIRECT RAW ASSIGNMENT (No encrypt function is called)
    const refresh_token = tokenObj.refresh_token || null;
    const refresh_token_expires_in = tokenObj.refresh_token_expires_in || null;

    let email = null, name = null, picture = null;
    if (tokenObj.access_token) {
      try {
        const meResp = await fetch('https://api.zoom.us/v2/users/me', {
          method: 'GET',
          headers: { 'Authorization': 'Bearer ' + tokenObj.access_token }
        });
        if (meResp.ok) {
          const meData = await meResp.json();
          email = meData.email || null;
          name = meData.first_name && meData.last_name ? (meData.first_name + ' ' + meData.last_name) : (meData.first_name || meData.last_name) || meData.id || null;
          picture = meData.pic_url || null;
        }
      } catch (_) { }
    }

    const infoForJwt = {
      refresh_token, refresh_token_expires_in, email, name, picture
    };
    const loginToken = jwt.sign(infoForJwt, CONFIG_ZOOM.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Zoom Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-zoom-auth';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('zoomRefreshToken', token);
              localStorage.setItem('zoomAuthOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #2D8CFF; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (e) {
    const safeMsg = ('' + e.message).replace(/'/g, "\\'");
    console.error("Zoom oauth2 callback V2 error:", e);
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-zoom-auth',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body><p>Authentication failed. Closing window...</p></body>
      </html>
    `);
  }
});

// STEP 3 (V2): Verify JWT (Returns Raw, Unencrypted Token)
app.get('/login/tokeninfo/zoom/v2', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_ZOOM.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    
    res.json({
      refresh_token: decoded.refresh_token, // Returns unencrypted format
      refresh_token_expires_in: decoded.refresh_token_expires_in,
      email: decoded.email,
      name: decoded.name,
      picture: decoded.picture,
      failed: false
    });
  } catch (err) {
    console.error("Tokeninfo/zoom/v2 error:", err);
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});



// ==========================================
// TRIPLE-ROUTE DISPATCHED ZOOM WEBHOOKS (SPLIT PIPELINES)
// ==========================================

const ZOOM_WEBHOOK_SECRET_TOKEN = process.env.ZOOM_WEBHOOK_SECRET_TOKEN;
const ZOOM_WEBHOOK_VERCEL_SECRET_TOKEN = process.env.ZOOM_WEBHOOK_VERCEL_SECRET_TOKEN;

// 1. Live Environment Endpoints (Bubble)
const BUBBLE_SUMMARY_LIVE = 'https://upward.page/api/1.1/wf/receive_zoom_summary';
const BUBBLE_RECORDING_LIVE = 'https://upward.page/api/1.1/wf/receive_zoom_recording';
const BUBBLE_TRANSCRIPT_LIVE = 'https://upward.page/api/1.1/wf/receive_zoom_recording_transcript';

// 2. Test Environment Endpoints (Bubble)
const BUBBLE_SUMMARY_TEST = 'https://upward.page/version-test/api/1.1/wf/receive_zoom_summary';
const BUBBLE_RECORDING_TEST = 'https://upward.page/version-test/api/1.1/wf/receive_zoom_recording';
const BUBBLE_TRANSCRIPT_TEST = 'https://upward.page/version-test/api/1.1/wf/receive_zoom_recording_transcript';

// 3. Vercel Environment Endpoints (New)
const VERCEL_SUMMARY = 'https://tryupward.page/api/public/hooks/zoom-summary';
const VERCEL_RECORDING = 'https://tryupward.page/api/public/hooks/zoom-recording';
const VERCEL_TRANSCRIPT = 'https://tryupward.page/api/public/hooks/zoom-transcript';

// Toggle this flag to true/false to enable/disable forwarding to the version-test environment
const SEND_TO_TEST_VERSION = true;

// Toggle this flag to true/false to enable/disable forwarding to Vercel
const SEND_TO_VERCEL = true;

// Isolated deduplication caches to prevent pipelines from blocking each other
const processedSummariesCache = new Set();
const processedVideosCache = new Set();
const processedTranscriptsCache = new Set();

/**
 * Helper to dispatch payloads to multiple targets: Bubble Live, Bubble Test, and Vercel.
 */
async function postToDestinations({ bubbleLive, bubbleTest, vercelEndpoint, payload, pipelineName }) {
  // Dispatch to Live Bubble database
  // try {
  //   console.log(`[Outbox] Dispatching ${pipelineName} to BUBBLE LIVE endpoint: ${bubbleLive}`);
  //   const liveRes = await axios.post(bubbleLive, payload, {
  //     headers: {
  //       'Content-Type': 'application/json',
  //       'Authorization': `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //     }
  //   });
  //   console.log(`[Outbox] Bubble Live Response [Status ${liveRes.status}]:`, JSON.stringify(liveRes.data));
  // } catch (err) {
  //   console.error(`[Outbox Error] Error posting ${pipelineName} to Live Bubble:`, err.response?.data || err.message);
  // }

  // Dispatch to Version-Test Bubble database (if toggle is active)
  // if (SEND_TO_TEST_VERSION) {
  //   try {
  //     console.log(`[Outbox] Dispatching ${pipelineName} to BUBBLE TEST endpoint: ${bubbleTest}`);
  //     const testRes = await axios.post(bubbleTest, payload, {
  //       headers: {
  //         'Content-Type': 'application/json',
  //         'Authorization': `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //       }
  //     });
  //     console.log(`[Outbox] Bubble Test Response [Status ${testRes.status}]:`, JSON.stringify(testRes.data));
  //   } catch (err) {
  //     console.error(`[Outbox Error] Error posting ${pipelineName} to Test Bubble:`, err.response?.data || err.message);
  //   }
  // }

  // Dispatch to Vercel API Endpoints (if toggle is active)
  if (SEND_TO_VERCEL && vercelEndpoint) {
    try {
      console.log(`[Outbox] Dispatching ${pipelineName} to VERCEL endpoint: ${vercelEndpoint}`);
      const vercelRes = await axios.post(vercelEndpoint, payload, {
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${process.env.VERCEL_AUTH_SECRET || process.env.BUBBLE_AUTH_SECRET}`,
          'x-zoom-webhook-secret': ZOOM_WEBHOOK_VERCEL_SECRET_TOKEN
        }
      });
      console.log(`[Outbox] Vercel Response [Status ${vercelRes.status}]:`, JSON.stringify(vercelRes.data));
    } catch (err) {
      console.error(`[Outbox Error] Error posting ${pipelineName} to Vercel:`, err.response?.data || err.message);
    }
  }
}

/**
 * Helper to retry Axios requests if they fail with a 401 or 403 (Zoom server sync lag)
 */
async function axiosWithRetry(config, maxRetries = 4, delayMs = 5000) {
  let currentDelay = delayMs;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      return await axios(config);
    } catch (error) {
      const status = error.response?.status;
      if ((status === 401 || status === 403) && attempt < maxRetries) {
        console.warn(
          `[Zoom Webhook] Got status ${status} (sync delay). Retrying in ${currentDelay / 1000}s... (Attempt ${attempt}/${maxRetries})`
        );
        await new Promise((resolve) => setTimeout(resolve, currentDelay));
        currentDelay *= 1.5;
      } else {
        throw error;
      }
    }
  }
}

/**
 * Parses WebVTT transcript file into clean JSON string
 */
function parseVttToJSON(vttText) {
  if (!vttText) return '[]';
  const lines = vttText.split(/\r?\n/);
  const parsedLines = [];
  let currentEntry = null;

  const timeRegex = /^(\d{2}:\d{2}:\d{2}\.\d{3}|\d{2}:\d{2}\.\d{3}) -->/;

  for (let line of lines) {
    line = line.trim();
    if (!line) continue;

    if (timeRegex.test(line)) {
      const startTime = line.split(' --> ')[0];
      const timeParts = startTime.split(':');
      let displayTime = '';
      if (timeParts.length === 3) {
        const hours = timeParts[0];
        const minutes = timeParts[1];
        const seconds = timeParts[2].split('.')[0];
        displayTime = hours !== '00' ? `${hours}:${minutes}:${seconds}` : `${minutes}:${seconds}`;
      } else {
        displayTime = startTime.split('.')[0];
      }

      currentEntry = {
        time: displayTime,
        speaker: 'Unknown',
        text: ''
      };
      continue;
    }

    if (currentEntry) {
      if (line.includes(':')) {
        const splitIdx = line.indexOf(':');
        currentEntry.speaker = line.substring(0, splitIdx).trim();
        currentEntry.text = line.substring(splitIdx + 1).trim();
      } else {
        currentEntry.text = line;
      }
      parsedLines.push(currentEntry);
      currentEntry = null;
    }
  }
  return JSON.stringify(parsedLines);
}

/**
 * Streams MP4 from Zoom, resolves CDN redirect, uploads to Mux, and cleans up
 */
async function streamZoomToMux({ downloadUrl, downloadToken, originalFilename, hostEmail }) {
  const fsSync = typeof require !== 'undefined' ? require('fs') : await import('fs');
  const fsPromises = fsSync.promises || fsSync;

  const tempDir = typeof UPLOAD_DIR !== 'undefined' ? UPLOAD_DIR : os.tmpdir();
  const uniqueId = Date.now() + '_' + Math.random().toString(36).substring(2, 11);
  const tempPath = path.join(tempDir, `zoom_${uniqueId}_temp.mp4`);

  console.log(`[Zoom Mux] Attempting redirect resolution for file: ${originalFilename}`);

  const redirectRes = await axiosWithRetry({
    method: 'get',
    url: downloadUrl,
    headers: { Authorization: `Bearer ${downloadToken}` },
    maxRedirects: 0,
    validateStatus: (status) => status === 302 || (status >= 200 && status < 300)
  });

  const finalDownloadUrl = redirectRes.headers.location;
  if (!finalDownloadUrl) {
    throw new Error('Could not resolve redirect location header from Zoom CDN');
  }

  console.log(`[Zoom Mux] Final secure URL obtained. Beginning stream to local temp file...`);

  const downloadRes = await axios({
    method: 'get',
    url: finalDownloadUrl,
    responseType: 'stream'
  });

  const writer = fsSync.createWriteStream(tempPath);
  downloadRes.data.pipe(writer);

  await new Promise((resolve, reject) => {
    writer.on('finish', resolve);
    writer.on('error', reject);
  });

  console.log(`[Zoom Mux] Temp file written successfully. Fetching credentials for host: ${hostEmail}`);

  // Triggers your perfectly-working uploadToMux helper function
  const muxCredentials = await getMuxCredentials(hostEmail);
  const uploadResult = await uploadToMux({
    filepath: tempPath,
    mimetype: 'video/mp4',
    originalFilename,
    tokenId: muxCredentials.id,
    tokenSecret: muxCredentials.secret
  });

  await fsPromises.unlink(tempPath).catch((err) => {
    console.error(`[Zoom Mux] Failed to delete temp file ${tempPath}:`, err.message);
  });

  return uploadResult;
}

// ==========================================
// EXPRESS ROUTE HANDLER
// ==========================================
app.post('/webhooks/zoom', async (req, res) => {
  try {
    // 1. Zoom Endpoint URL Validation Challenge
    if (req.body.event === 'endpoint.url_validation') {
      const plainToken = req.body.payload?.plainToken;
      if (!plainToken) return res.status(400).send('Missing plainToken');

      const hashForValidation = crypto
        .createHmac('sha256', ZOOM_WEBHOOK_SECRET_TOKEN)
        .update(plainToken)
        .digest('hex');

      console.log('[Webhook Router] URL validation challenge parsed successfully');
      return res.status(200).json({
        plainToken: plainToken,
        encryptedToken: hashForValidation
      });
    }

    // 2. Acknowledge Zoom event immediately to prevent retries
    res.status(200).send('EVENT_RECEIVED');

    const { event, payload } = req.body;
    if (!payload || !payload.object) return;

    // --- Dynamic Field Mapping based on Event Type ---
    let meetingId = '';
    let meetingUuid = '';
    let meetingTopic = '';
    let startTime = '';

    if (event === 'meeting.summary_completed') {
      meetingId = payload.object.meeting_id;
      meetingUuid = payload.object.meeting_uuid;
      meetingTopic = payload.object.meeting_topic || '';
      startTime = payload.object.meeting_start_time || '';
    } else {
      meetingId = payload.object.id;
      meetingUuid = payload.object.uuid;
      meetingTopic = payload.object.topic || '';
      startTime = payload.object.start_time || '';
    }

    // ==========================================
    // HANDLER: meeting.summary_completed
    // ==========================================
    if (event === 'meeting.summary_completed') {
      const cacheKey = `summary_${meetingId}`;

      // Deduplication check for Summary pipeline
      if (processedSummariesCache.has(cacheKey)) {
        console.log(`[Webhook Router] Ignoring duplicate Summary trigger for key: ${cacheKey}`);
        return;
      }
      processedSummariesCache.add(cacheKey);
      setTimeout(() => processedSummariesCache.delete(cacheKey), 15000); // 15s lock

      console.log(`[Webhook Router] Processing event "${event}" for Meeting ID: ${meetingId}`);

      let rawSummary = payload.summary_content || payload.object.summary_content || '';
      let summaryDocUrl = payload.summary_doc_url || payload.object.summary_doc_url || '';

      if (typeof rawSummary === 'object' && rawSummary !== null) {
        console.log('[Webhook Router] Summary is a JSON object. Parsing fields to Markdown...');
        const summaryText = rawSummary.summary || '';
        const nextSteps = Array.isArray(rawSummary.next_steps) 
          ? rawSummary.next_steps.map((step) => `* ${step}`).join('\n') 
          : '';
        rawSummary = `${summaryText}\n\n### Next Steps:\n${nextSteps}`.trim();
      }

      const summaryPayload = {
        meeting_id: meetingId,
        meeting_uuid: meetingUuid,
        meeting_topic: meetingTopic,
        start_time: startTime,
        summary_content: rawSummary,
        summary_doc_url: summaryDocUrl
      };

      console.log(`[Webhook Router] Forwarding Summary Payload...`);
      await postToDestinations({
        bubbleLive: BUBBLE_SUMMARY_LIVE,
        bubbleTest: BUBBLE_SUMMARY_TEST,
        vercelEndpoint: VERCEL_SUMMARY,
        payload: summaryPayload,
        pipelineName: 'Summary'
      });
    }

    // ==========================================
    // HANDLER: recording.completed OR recording.transcript_completed
    // ==========================================
    if (event === 'recording.completed' || event === 'recording.transcript_completed') {
      const files = payload.object.recording_files || [];
      const videoFile = files.find((f) => f.file_type === 'MP4');
      const transcriptFile = files.find((f) => f.file_type === 'TRANSCRIPT');

      const downloadToken = 
        req.body.download_token || 
        payload.download_token || 
        req.body.payload?.download_token || 
        payload.object?.download_token || 
        '';

      if (!downloadToken) {
        console.error('[Webhook Router] Error: download_token was empty in the payload');
        return;
      }

      // 1. Process Video Pathway (recording.completed)
      if (event === 'recording.completed' && videoFile) {
        const cacheKey = `video_${meetingId}`;
        
        if (processedVideosCache.has(cacheKey)) {
          console.log(`[Webhook Router] Ignoring duplicate Video trigger for key: ${cacheKey}`);
        } else {
          processedVideosCache.add(cacheKey);
          setTimeout(() => processedVideosCache.delete(cacheKey), 15000); // 15s lock

          console.log(`[Webhook Router] Processing MP4 video recording for Meeting ID: ${meetingId}`);
          const directVideoUrl = `${videoFile.download_url}?token=${downloadToken}`;
          let muxUploadId = '';

          try {
            const muxResult = await streamZoomToMux({
              downloadUrl: videoFile.download_url,
              downloadToken,
              originalFilename: `${meetingTopic || 'zoom_recording'}_${meetingId}.mp4`,
              hostEmail: payload.object.host_email
            });
            
            muxUploadId = muxResult?.mux_upload_id || '';
            console.log(`[Webhook Router] Mux Direct Upload initiated. Successfully mapped ID: ${muxUploadId}`);
          } catch (err) {
            console.error('[Webhook Router] Failed streaming Video recording to Mux:', err.message);
          }

          const recordingPayload = {
            meeting_id: meetingId,
            meeting_uuid: meetingUuid,
            meeting_topic: meetingTopic,
            start_time: startTime,
            mux_upload_id: muxUploadId,
            video_url: directVideoUrl
          };

          console.log(`\n--- [OUTGOING VIDEO PAYLOAD] ---`);
          console.log(JSON.stringify(recordingPayload, null, 2));
          console.log('------------------------------------\n');

          await postToDestinations({
            bubbleLive: BUBBLE_RECORDING_LIVE,
            bubbleTest: BUBBLE_RECORDING_TEST,
            vercelEndpoint: VERCEL_RECORDING,
            payload: recordingPayload,
            pipelineName: 'Video Recording'
          });
        }
      }

      // 2. Process Transcript Pathway (recording.completed OR recording.transcript_completed)
      if (transcriptFile) {
        const cacheKey = `transcript_${meetingId}`;

        if (processedTranscriptsCache.has(cacheKey)) {
          console.log(`[Webhook Router] Ignoring duplicate Transcript trigger for key: ${cacheKey}`);
        } else {
          processedTranscriptsCache.add(cacheKey);
          setTimeout(() => processedTranscriptsCache.delete(cacheKey), 15000); // 15s lock

          console.log(`[Webhook Router] Processing VTT transcript file for Meeting ID: ${meetingId}`);
          let transcriptJson = '[]';

          try {
            console.log(`[Webhook Router] Resolving transcript redirect with retry logic...`);
            const transcriptRedirectRes = await axiosWithRetry({
              method: 'get',
              url: transcriptFile.download_url,
              headers: { Authorization: `Bearer ${downloadToken}` },
              maxRedirects: 0,
              validateStatus: (status) => status === 302 || (status >= 200 && status < 300)
            });

            const finalTranscriptUrl = transcriptRedirectRes.headers.location;
            if (finalTranscriptUrl) {
              console.log(`[Webhook Router] Downloading resolved transcript stream...`);
              const vttRes = await axios({ method: 'get', url: finalTranscriptUrl });
              transcriptJson = parseVttToJSON(vttRes.data);
            }
          } catch (err) {
            console.error('[Webhook Router] Failed retrieving VTT transcript:', err.message);
          }

          const transcriptPayload = {
            meeting_id: meetingId,
            meeting_uuid: meetingUuid,
            meeting_topic: meetingTopic,
            start_time: startTime,
            transcript_json: transcriptJson
          };

          console.log(`\n--- [OUTGOING TRANSCRIPT PAYLOAD] ---`);
          console.log(JSON.stringify(transcriptPayload, null, 2));
          console.log('------------------------------------\n');

          await postToDestinations({
            bubbleLive: BUBBLE_TRANSCRIPT_LIVE,
            bubbleTest: BUBBLE_TRANSCRIPT_TEST,
            vercelEndpoint: VERCEL_TRANSCRIPT,
            payload: transcriptPayload,
            pipelineName: 'Transcript'
          });
        }
      }
    }

  } catch (error) {
    console.error('[Webhook Router] Error routing Zoom webhook events:', error.message);
  }
});




/////////////////////////////////////////////////////
///////////     Google Analytics   /////////////////
////////////////////////////////////////////////////

const CONFIG_GOOGLE_ANALYTICS = {
  DEFAULT_CLIENT_ID: process.env.GOOGLE_ANALYTICS_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.GOOGLE_ANALYTICS_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '5m',
  COOKIE_NAME: 'google_analytics_auth_state',
  SCOPES: [
    "https://www.googleapis.com/auth/analytics.edit",
    "https://www.googleapis.com/auth/analytics.readonly"
  ]
};

// Helper: Get Dynamic Google Analytics Credentials & Domain
async function getGoogleAnalyticsCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_GOOGLE_ANALYTICS.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_GOOGLE_ANALYTICS.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_GOOGLE_ANALYTICS.DEFAULT_DOMAIN}/login/google-analytics/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_google_analytics_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/google-analytics/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Google Analytics Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== STATE UTILS ====
function generateAnalyticsStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_GOOGLE_ANALYTICS.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_ANALYTICS.TOKEN_EXPIRY });
}
function verifyAnalyticsStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_GOOGLE_ANALYTICS.JWT_SECRET);
  } catch (e) {
    return null;
  }
}

// === OAUTH2 LOGIN ENDPOINT ===
app.get('/login/google-analytics', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: "Origin parameter is required" });

  // 1. Fetch Config
  const creds = await getGoogleAnalyticsCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/google-analytics?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateAnalyticsStateToken(origin, member_unique_id);
  res.cookie(CONFIG_GOOGLE_ANALYTICS.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 5 * 60 * 1000 // 5 minutes
  });

  // 4. Create Dynamic OAuth Client
  const dynamicOauth2Client = new google.auth.OAuth2(
    creds.clientId,
    creds.clientSecret,
    creds.redirectUri
  );

  const url = dynamicOauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: false,
    scope: CONFIG_GOOGLE_ANALYTICS.SCOPES
  });
  res.redirect(url);
});

// === OAUTH2 CALLBACK ===
app.get('/login/google-analytics/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GOOGLE_ANALYTICS.COOKIE_NAME];
  
  const decodedState = verifyAnalyticsStateToken(stateToken);
  res.clearCookie(CONFIG_GOOGLE_ANALYTICS.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials
    const creds = await getGoogleAnalyticsCredentials(memberUniqueId);

    // 2. Create Dynamic Client
    const dynamicOauth2Client = new google.auth.OAuth2(
      creds.clientId,
      creds.clientSecret,
      creds.redirectUri
    );

    const { tokens } = await dynamicOauth2Client.getToken(code);

    const refresh_token = tokens.refresh_token || null;
    const access_token = tokens.access_token || null;
    const expires_in = tokens.expiry_date
      ? Math.floor((tokens.expiry_date - Date.now()) / 1000)
      : null;

    const infoForJwt = {
      refresh_token,
      access_token,
      expires_in
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_GOOGLE_ANALYTICS.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Analytics Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-google-analytics';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('googleAnalyticsRefreshToken', token);
              localStorage.setItem('googleAnalyticsAuthOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #4285F4; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ("" + error.message).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Analytics Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-analytics',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// === TOKEN INFO VERIFICATION ENDPOINT ===
app.get('/login/tokeninfo/analytics', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_GOOGLE_ANALYTICS.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    res.json({
      refresh_token: decoded.refresh_token,
      access_token: decoded.access_token,
      expires_in: decoded.expires_in,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});



///////////////////////////////////////////////////
//////  IPX SERVER FOR IMAGE OPTIMIZATION  ////////
///////////////////////////////////////////////////
const ipx = createIPX({
  httpStorage: ipxHttpStorage({
    domains: [
      "upward.s3.us-east-2.wasabisys.com",
      "aa70287ff58ea68c3f5d2d6e98c40119.cdn.bubble.io",
      "s3.us-east-2.wasabisys.com",
      "1house.info"
      // ,"another-allowed-remote-host.com"
    ]
    // You can also use a RegExp/string for wildcards if needed, but restrict as much as possible for security!
  })
});
app.use('/ipx', createIPXNodeServer(ipx));


///////////////////////////////////////////////////
////////////    Google Meet Auth    ///////////////
///////////////////////////////////////////////////

const CONFIG_GOOGLE_MEET = {
  DEFAULT_CLIENT_ID: process.env.GOOGLE_MEET_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.GOOGLE_MEET_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '5m',
  COOKIE_NAME: 'google_meet_auth_state',
  SCOPES: [
    "https://www.googleapis.com/auth/meetings.space.created"
  ]
};

// Helper: Get Dynamic Google Meet Credentials & Domain
async function getGoogleMeetCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_GOOGLE_MEET.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_GOOGLE_MEET.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_GOOGLE_MEET.DEFAULT_DOMAIN}/login/google/meet/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_google_meet_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/google/meet/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Google Meet Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// TOKEN UTILS
function generateMeetStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_GOOGLE_MEET.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_MEET.TOKEN_EXPIRY });
}
function verifyMeetStateToken(token) {
  try { return jwt.verify(token, CONFIG_GOOGLE_MEET.JWT_SECRET); } catch (err) { return null; }
}

// STEP 1: Start OAuth
app.get('/login/google/meet', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Config to see where this user SHOULD be
  const creds = await getGoogleMeetCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/google/meet?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateMeetStateToken(origin, member_unique_id);
  res.cookie(CONFIG_GOOGLE_MEET.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 300000,
  });

  // 4. Create Dynamic OAuth Client just for URL generation
  const dynamicOauth2Client = new google.auth.OAuth2(
    creds.clientId,
    creds.clientSecret,
    creds.redirectUri
  );

  const url = dynamicOauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: false,
    scope: CONFIG_GOOGLE_MEET.SCOPES,
    state: stateToken // Pass state in URL for verification later? Google handles this differently but usually returns what we send.
    // However, we rely on the COOKIE for the state verification in our flow, 
    // but Google sometimes requires state in the URL to pass it back to callback.
    // We didn't use state param in previous Google implementation, relying on cookie. 
    // We will stick to cookie but adding state param to URL is harmless standard practice.
  });
  
  res.redirect(url);
});

// STEP 2: Callback
app.get('/login/google/meet/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GOOGLE_MEET.COOKIE_NAME];
  
  const decodedState = verifyMeetStateToken(stateToken);
  res.clearCookie(CONFIG_GOOGLE_MEET.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
     return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }
  
  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials (so we use the correct Client ID/Secret/RedirectURI)
    const creds = await getGoogleMeetCredentials(memberUniqueId);

    // 2. Create Client
    const dynamicOauth2Client = new google.auth.OAuth2(
      creds.clientId,
      creds.clientSecret,
      creds.redirectUri
    );

    const { tokens } = await dynamicOauth2Client.getToken(code);

    const refresh_token = tokens.refresh_token || null;
    const access_token = tokens.access_token || null;
    const expires_in = tokens.expiry_date
      ? Math.floor((tokens.expiry_date - Date.now()) / 1000)
      : null;

    const infoForJwt = {
      refresh_token,
      access_token,
      expires_in
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_GOOGLE_MEET.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Meet Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-google-meet';
            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({ source, loginToken: token, status: 'success' }, targetOrigin);
              localStorage.setItem('googleMeetRefreshToken', token);
              localStorage.setItem('googleMeetAuthOrigin', targetOrigin);
              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #4285F4; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ('' + error.message).replace(/'/g, "\\'");
    console.error("Google Meet callback error:", error);
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Meet Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-meet',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== MEET TOKEN VERIFY ENDPOINT ====
app.get('/login/tokeninfo/meet', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_GOOGLE_MEET.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    res.json({
      refresh_token: decoded.refresh_token,
      access_token: decoded.access_token,
      expires_in: decoded.expires_in,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
//      Google Login OAuth (profile only)        //
///////////////////////////////////////////////////

// ==== CONFIGURATION ====

const CONFIG_GOOGLE_LOGIN = {
  DEFAULT_CLIENT_ID: process.env.GOOGLE_LOGIN_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.GOOGLE_LOGIN_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET, 
  TOKEN_EXPIRY: '2m',
  COOKIE_NAME: 'google_login_state'
};

// Helper: Get Dynamic Google Login Credentials & Domain
async function getGoogleLoginCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_GOOGLE_LOGIN.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_GOOGLE_LOGIN.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_GOOGLE_LOGIN.DEFAULT_DOMAIN}/login/google/oauth/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_google_login_credentials", {
  //     method: "POST",
  //     headers: { 
  //       "Content-Type": "application/json",
  //       "Authorization": `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //     },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/google/oauth/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Google Login Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== UTILITY FUNCTIONS ====
function generateLoginStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_GOOGLE_LOGIN.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_LOGIN.TOKEN_EXPIRY });
}
function verifyLoginStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_GOOGLE_LOGIN.JWT_SECRET);
  } catch (err) {
    return null;
  }
}

// ==== LOGIN: GOOGLE OAUTH FOR PROFILE ====
app.get('/login/google/oauth', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Config
  const creds = await getGoogleLoginCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/google/oauth?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateLoginStateToken(origin, member_unique_id);
  res.cookie(CONFIG_GOOGLE_LOGIN.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 120000, // 2 min
  });

  // 4. Create Dynamic OAuth Client
  const dynamicOauth2Client = new google.auth.OAuth2(
    creds.clientId,
    creds.clientSecret,
    creds.redirectUri
  );

  const url = dynamicOauth2Client.generateAuthUrl({
    access_type: 'online',
    prompt: 'select_account',
    include_granted_scopes: true,
    scope: [
      'https://www.googleapis.com/auth/userinfo.email',
      'https://www.googleapis.com/auth/userinfo.profile'
    ],
  });
  res.redirect(url);
});

// ==== GOOGLE OAUTH2 CALLBACK (/login/google/oauth/callback)====
app.get('/login/google/oauth/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GOOGLE_LOGIN.COOKIE_NAME];
  
  const decodedState = verifyLoginStateToken(stateToken);
  res.clearCookie(CONFIG_GOOGLE_LOGIN.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials
    const creds = await getGoogleLoginCredentials(memberUniqueId);

    // 2. Create Dynamic Client
    const dynamicOauth2Client = new google.auth.OAuth2(
      creds.clientId,
      creds.clientSecret,
      creds.redirectUri
    );

    const { tokens } = await dynamicOauth2Client.getToken(code);
    dynamicOauth2Client.setCredentials(tokens);

    const oauth2 = google.oauth2({ version: 'v2', auth: dynamicOauth2Client });
    const { data } = await oauth2.userinfo.get();

    // Extract names (prefer given/family, fallback split)
    let first_name = data.given_name, last_name = data.family_name;
    if (!first_name || !last_name) {
      if (data.name) {
        const parts = data.name.trim().split(/\s+/);
        first_name = parts[0];
        last_name = parts.length > 1 ? parts.slice(1).join(' ') : '';
      } else {
        first_name = last_name = '';
      }
    }

    const infoForJwt = {
      first_name: first_name,
      last_name: last_name,
      email: data.email,
      picture: data.picture
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_GOOGLE_LOGIN.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_LOGIN.TOKEN_EXPIRY });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google OAuth Login</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-google-login';

            // Try postMessage to opener
            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              // Fallback: localStorage
              localStorage.setItem('googleLoginToken', token);
              localStorage.setItem('googleLoginOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }

            window.addEventListener('beforeunload', function() {
              if (window.opener && !window.opener.closed) {
                window.opener.postMessage({
                  source: source, loginToken: token, status: 'success'
                }, targetOrigin);
              }
            });
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #4285F4; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ('' + error.message).replace(/'/g, "\\'");
    console.error("OAuth2 /oauth callback error:", error);
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Authentication Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-login',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== TOKEN INFO ENDPOINT FOR /login/google/oauth TOKENS ====
app.get('/login/tokeninfo/google', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_GOOGLE_LOGIN.JWT_SECRET);

    res.json({
      first_name: decoded.first_name,
      last_name: decoded.last_name,
      email: decoded.email,
      picture: decoded.picture,
      failed: false
    });
  } catch (err) {
    console.error("Tokeninfo/google error:", err);
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
//      Facebook Login OAuth (profile only)      //
///////////////////////////////////////////////////

const CONFIG_FACEBOOK_LOGIN = {
  DEFAULT_APP_ID: process.env.FACEBOOK_APP_ID,
  DEFAULT_APP_SECRET: process.env.FACEBOOK_APP_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '2m',
  COOKIE_NAME: 'facebook_login_state'
};

// Helper: Get Dynamic Facebook Login Credentials & Domain
async function getFacebookLoginCredentials(memberUniqueId) {
  let credentials = {
    appId: CONFIG_FACEBOOK_LOGIN.DEFAULT_APP_ID,
    appSecret: CONFIG_FACEBOOK_LOGIN.DEFAULT_APP_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_FACEBOOK_LOGIN.DEFAULT_DOMAIN}/login/facebook/oauth/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_facebook_login_credentials", {
  //     method: "POST",
  //     headers: { 
  //       "Content-Type": "application/json",
  //       "Authorization": `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //     },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.app_id && data.app_secret) {
  //         credentials.appId = data.app_id;
  //         credentials.appSecret = data.app_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/facebook/oauth/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Facebook Login Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== State Token utils ====
function generateFbLoginStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_FACEBOOK_LOGIN.JWT_SECRET, { expiresIn: CONFIG_FACEBOOK_LOGIN.TOKEN_EXPIRY });
}
function verifyFbLoginStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_FACEBOOK_LOGIN.JWT_SECRET);
  } catch {
    return null;
  }
}

// ==== FACEBOOK LOGIN START ====
app.get('/login/facebook/oauth', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Config
  const creds = await getFacebookLoginCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/facebook/oauth?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateFbLoginStateToken(origin, member_unique_id);
  res.cookie(CONFIG_FACEBOOK_LOGIN.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 120000
  });

  const authUrl = `https://www.facebook.com/v19.0/dialog/oauth?client_id=${encodeURIComponent(creds.appId)}`
    + `&redirect_uri=${encodeURIComponent(creds.redirectUri)}`
    + `&scope=email,public_profile`
    + `&response_type=code`
    + `&state=facebook-login`;

  res.redirect(authUrl);
});

// ==== FACEBOOK OAUTH CALLBACK ====
app.get('/login/facebook/oauth/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_FACEBOOK_LOGIN.COOKIE_NAME];
  
  const decodedState = verifyFbLoginStateToken(stateToken);
  res.clearCookie(CONFIG_FACEBOOK_LOGIN.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials (to get correct app_id/secret/redirect_uri)
    const creds = await getFacebookLoginCredentials(memberUniqueId);

    // 2. Exchange code for access_token:
    const accessResp = await axios.get('https://graph.facebook.com/v19.0/oauth/access_token', {
      params: {
        client_id: creds.appId,
        client_secret: creds.appSecret,
        redirect_uri: creds.redirectUri,
        code
      }
    });
    const access_token = accessResp.data.access_token;

    // 3. Fetch user info
    const userResp = await axios.get('https://graph.facebook.com/me', {
      params: {
        fields: 'id,first_name,last_name,email,picture.type(large)',
        access_token
      }
    });
    const user = userResp.data;

    const infoForJwt = {
      first_name: user.first_name || "",
      last_name: user.last_name || "",
      email: user.email || "",
      picture: user.picture?.data?.url || ""
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_FACEBOOK_LOGIN.JWT_SECRET, { expiresIn: CONFIG_FACEBOOK_LOGIN.TOKEN_EXPIRY });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Facebook OAuth Login</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-facebook-login';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('facebookLoginToken', token);
              localStorage.setItem('facebookLoginOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }

            window.addEventListener('beforeunload', function() {
              if (window.opener && !window.opener.closed) {
                window.opener.postMessage({
                  source: source,
                  loginToken: token,
                  status: 'success'
                }, targetOrigin);
              }
            });
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #1877f3; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ('' + error.message).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Authentication Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-facebook-login',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== TOKEN INFO ENDPOINT FOR /login/facebook/oauth TOKENS ====
app.get('/login/tokeninfo/facebook', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_FACEBOOK_LOGIN.JWT_SECRET);

    res.json({
      first_name: decoded.first_name,
      last_name: decoded.last_name,
      email: decoded.email,
      picture: decoded.picture,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
///   Apple Login OAuth (one-time profile only)  ///
///////////////////////////////////////////////////

// Config (set your Service ID and Companion domain)
const APPLE_CLIENT_ID = process.env.APPLE_CLIENT_ID;  // Your Service ID (ex: com.example.web)
const APPLE_REDIRECT_URI = `https://${process.env.COMPANION_DOMAIN}/login/apple/callback`;
const APPLE_JWT_SECRET = process.env.COMPANION_SECRET; // Use your app's JWT secret
const APPLE_COOKIE_NAME = 'apple_login_state';

// STATE HANDLING
const TOKEN_EXPIRY = '2m';
function generateAppleState(origin) {
  return jwt.sign({ origin }, APPLE_JWT_SECRET, { expiresIn: TOKEN_EXPIRY });
}
function verifyAppleState(token) {
  try {
    const decoded = jwt.verify(token, APPLE_JWT_SECRET);
    return decoded.origin;
  } catch (e) { return null; }
}

// 1. Start Apple login
app.get('/login/apple/oauth', (req, res) => {
  const { origin } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  const stateToken = generateAppleState(origin);
  res.cookie(APPLE_COOKIE_NAME, stateToken, {
    httpOnly: true, secure: true, sameSite: 'none', maxAge: 120000
  });

  const params = new URLSearchParams({
    client_id: APPLE_CLIENT_ID,
    redirect_uri: APPLE_REDIRECT_URI,
    response_type: 'code id_token',
    scope: 'name email',
    response_mode: 'form_post',
    state: 'apple-login'
  });
  res.redirect(`https://appleid.apple.com/auth/authorize?${params.toString()}`);
});

// 2. Apple callback (POST)
app.post('/login/apple/callback', express.urlencoded({ extended: true }), (req, res) => {
  // Apple will POST: code, id_token, state, user (only first sign-in)
  const stateToken = req.cookies[APPLE_COOKIE_NAME];
  if (!stateToken) return res.status(400).send('Missing state token');
  const origin = verifyAppleState(stateToken);
  if (!origin) return res.status(400).send('Invalid state token');
  res.clearCookie(APPLE_COOKIE_NAME);

  const problem = signInProblem(req.body);
  if (problem) {
    return res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Apple sign-in</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-apple-login',
            status: 'error',
            error: '${problem}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>${problem} You can close this window.</p>
      </body>
      </html>
    `);
  }

  // Extract user info
  let first_name = "", last_name = "", email = "", picture = null;
  if (req.body.user) {
    try {
      const userObj = JSON.parse(req.body.user);
      first_name = userObj.name ? userObj.name.firstName : "";
      last_name = userObj.name ? userObj.name.lastName : "";
      email = userObj.email || "";
    } catch (e) { }
  }
  // If not present, fallback: email from id_token
  if (!email && req.body.id_token) {
    try {
      const decoded = JSON.parse(Buffer.from(req.body.id_token.split('.')[1], 'base64').toString());
      email = decoded.email || "";
    } catch (e) { }
  }

  const infoForJwt = {
    first_name,
    last_name,
    email,
    picture: null
  };
  const loginToken = jwt.sign(infoForJwt, APPLE_JWT_SECRET, { expiresIn: TOKEN_EXPIRY });

  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>Apple OAuth Login</title>
      <script>
        (function() {
          const token = '${loginToken}';
          const targetOrigin = '${origin}';
          const source = 'companion-apple-login';

          if (window.opener && !window.opener.closed) {
            window.opener.postMessage({ source, loginToken: token, status: 'success' }, targetOrigin);
            localStorage.setItem('appleLoginToken', token);
            localStorage.setItem('appleLoginOrigin', targetOrigin);
            setTimeout(() => window.close(), 100);
          } else {
            document.getElementById('auto-close').style.display = 'none';
            document.getElementById('manual-close').style.display = 'block';
          }
          window.addEventListener('beforeunload', function() {
            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({ source, loginToken: token, status: 'success' }, targetOrigin);
            }
          });
        })();
      </script>
      <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
        #manual-close { display: none; margin-top: 20px; }
        button { padding: 10px 20px; background: #000000; color: white; border: none; border-radius: 4px; cursor: pointer; }
      </style>
    </head>
    <body>
      <p id="auto-close">Authentication complete. Closing window...</p>
      <div id="manual-close">
        <p>Authentication complete. You may now close this window.</p>
        <button onclick="window.close()">Close Window</button>
      </div>
    </body>
    </html>
  `);
});

// 3. Token verification endpoint
app.get('/login/tokeninfo/apple', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });
  try {
    const decoded = jwt.verify(token, APPLE_JWT_SECRET);
    res.json({
      first_name: decoded.first_name,
      last_name: decoded.last_name,
      email: decoded.email,
      picture: null,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});



///////////////////////////////////////////////////
//         LinkedIn Login OAuth (OpenID)         //
///////////////////////////////////////////////////

const CONFIG_LINKEDIN_LOGIN = {
  DEFAULT_CLIENT_ID: process.env.LINKEDIN_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.LINKEDIN_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '2m',
  COOKIE_NAME: 'linkedin_login_state'
};

// Helper: Get Dynamic LinkedIn Login Credentials & Domain
async function getLinkedinLoginCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_LINKEDIN_LOGIN.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_LINKEDIN_LOGIN.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_LINKEDIN_LOGIN.DEFAULT_DOMAIN}/login/linkedin/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_linkedin_login_credentials", {
  //     method: "POST",
  //     headers: { 
  //       "Content-Type": "application/json",
  //       "Authorization": `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //     },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/linkedin/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[LinkedIn Login Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== State Token Utils ====
function generateLinkedinLoginStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_LINKEDIN_LOGIN.JWT_SECRET, { expiresIn: CONFIG_LINKEDIN_LOGIN.TOKEN_EXPIRY });
}
function verifyLinkedinLoginStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_LINKEDIN_LOGIN.JWT_SECRET);
  } catch {
    return null;
  }
}

// ==== 1. Kick off login ====
app.get('/login/linkedin/oauth', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Config
  const creds = await getLinkedinLoginCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/linkedin/oauth?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate State & Set Cookie
  const stateToken = generateLinkedinLoginStateToken(origin, member_unique_id);
  res.cookie(CONFIG_LINKEDIN_LOGIN.COOKIE_NAME, stateToken, {
    httpOnly: true, secure: true, sameSite: 'none', maxAge: 120000
  });

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: creds.clientId,
    redirect_uri: creds.redirectUri,
    state: 'linkedin-login', // LinkedIn requires this for CSRF, though we use cookie + JWT for our own verification
    scope: 'openid email profile'
  });

  res.redirect('https://www.linkedin.com/oauth/v2/authorization?' + params.toString());
});

// ==== 2. Handle callback and POST to plugin ====
app.get('/login/linkedin/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_LINKEDIN_LOGIN.COOKIE_NAME];
  
  const decodedState = verifyLinkedinLoginStateToken(stateToken);
  res.clearCookie(CONFIG_LINKEDIN_LOGIN.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Credentials (to get correct client_id/secret/redirect_uri)
    const creds = await getLinkedinLoginCredentials(memberUniqueId);

    // 2. Exchange code for access_token & id_token
    const tokenResp = await axios.post('https://www.linkedin.com/oauth/v2/accessToken', new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: creds.redirectUri,
      client_id: creds.clientId,
      client_secret: creds.clientSecret
    }).toString(), {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });

    const access_token = tokenResp.data.access_token;
    const id_token = tokenResp.data.id_token;

    // 3. Decode the id_token JWT for name/email/profile
    let first_name = "", last_name = "", email = "", picture = null;
    if (id_token) {
      try {
        // decode JWT
        const payload = JSON.parse(Buffer.from(id_token.split('.')[1], 'base64').toString());
        // LinkedIn OpenID typically gives these
        first_name = payload.given_name || payload.name || "";
        last_name = payload.family_name || "";
        email = payload.email || payload.email_verified || "";
        picture = payload.picture || null;
        // Fallback: sometimes "sub" or other properties
        if (!email && payload.sub) email = payload.sub;
      } catch (e) { }
    }

    // If fallback, still get legacy info per old method:
    if (!first_name || !last_name || !email) {
      try {
        const [profileResp, emailResp] = await Promise.all([
          axios.get('https://api.linkedin.com/v2/me?projection=(id,localizedFirstName,localizedLastName,profilePicture(displayImage~:playableStreams))', {
            headers: { Authorization: 'Bearer ' + access_token }
          }),
          axios.get('https://api.linkedin.com/v2/emailAddress?q=members&projection=(elements*(handle~))', {
            headers: { Authorization: 'Bearer ' + access_token }
          })
        ]);
        const profile = profileResp.data;
        email = (emailResp.data.elements[0]['handle~'] && emailResp.data.elements[0]['handle~'].emailAddress) || email;
        first_name = profile.localizedFirstName || first_name;
        last_name = profile.localizedLastName || last_name;

        if (profile.profilePicture && profile.profilePicture['displayImage~'] && profile.profilePicture['displayImage~'].elements) {
          const elementsArray = profile.profilePicture['displayImage~'].elements;
          picture = elementsArray[elementsArray.length - 1].identifiers[0].identifier;
        }
      } catch { }
    }

    const infoForJwt = {
      first_name: first_name || "",
      last_name: last_name || "",
      email: email || "",
      picture: picture || null
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_LINKEDIN_LOGIN.JWT_SECRET, { expiresIn: CONFIG_LINKEDIN_LOGIN.TOKEN_EXPIRY });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>LinkedIn OAuth Login</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-linkedin-login';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('linkedinLoginToken', token);
              localStorage.setItem('linkedinLoginOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #0077b5; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ('' + error.message).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>LinkedIn Auth Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-linkedin-login',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== 3. Verify JWT endpoint for plugin ====
app.get('/login/tokeninfo/linkedin', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });
  try {
    const decoded = jwt.verify(token, CONFIG_LINKEDIN_LOGIN.JWT_SECRET);
    res.json({
      first_name: decoded.first_name,
      last_name: decoded.last_name,
      email: decoded.email,
      picture: decoded.picture,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});

///////////////////////////////////////////////////
/////////    GOOGLE DRIVE PICKER    ///////////////
///////////////////////////////////////////////////


const CONFIG_GDRIVE_PICKER = {
  CLIENT_ID:     process.env.GOOGLE_DRIVE_CLIENT_ID,
  CLIENT_SECRET: process.env.GOOGLE_DRIVE_CLIENT_SECRET,
  JWT_SECRET:    process.env.COMPANION_SECRET,
  COMPANION_DOMAIN: 'services.upward.page',
  COOKIE_NAME:   'gdrive_picker_state',
  TOKEN_EXPIRY:  '3m',
  SCOPE:         'https://www.googleapis.com/auth/drive.file'
};

const gdriveOauth2Client = new google.auth.OAuth2(CONFIG_GDRIVE_PICKER.CLIENT_ID, CONFIG_GDRIVE_PICKER.CLIENT_SECRET, `https://${CONFIG_GDRIVE_PICKER.COMPANION_DOMAIN}/login/gdrive_picker/callback`
);

function generateGDriveStateToken(origin) {
  return jwt.sign({ origin }, CONFIG_GDRIVE_PICKER.JWT_SECRET, { expiresIn: CONFIG_GDRIVE_PICKER.TOKEN_EXPIRY });
}
function verifyGDriveStateToken(token) {
  try {
    const decoded = jwt.verify(token, CONFIG_GDRIVE_PICKER.JWT_SECRET);
    return decoded.origin;
  } catch (err) {
    return null;
  }
}

// --- 1. Start Google Drive Picker OAuth
app.get('/login/gdrive_picker', (req, res) => {
  const { origin } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // Set state as signed JWT with origin
  const stateToken = generateGDriveStateToken(origin);
  res.cookie(CONFIG_GDRIVE_PICKER.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 3 * 60 * 1000 // 3 minutes
  });

  const url = gdriveOauth2Client.generateAuthUrl({
    access_type: 'online',
    prompt: 'select_account',
    include_granted_scopes: false,
    scope: [CONFIG_GDRIVE_PICKER.SCOPE]
    // No need to set redirect_uri, set in client config above.
  });

  res.redirect(url);
});

// --- 2. OAuth2 callback
app.get('/login/gdrive_picker/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GDRIVE_PICKER.COOKIE_NAME];
  if (!stateToken) return res.status(400).send('Missing state token');
  const origin = verifyGDriveStateToken(stateToken);
  if (!origin) return res.status(400).send('Invalid or expired state token');
  res.clearCookie(CONFIG_GDRIVE_PICKER.COOKIE_NAME);

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    const { tokens } = await gdriveOauth2Client.getToken(code);
    const access_token = tokens.access_token;

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Drive Auth</title>
        <script>
          (function() {
            window.opener && window.opener.postMessage({
              source: 'companion-google-login',
              status: 'success',
              access_token: '${access_token}'
            }, '${origin}');
            setTimeout(() => window.close(), 150);
          })();
        </script>
      </head>
      <body>
        <p>Google Drive authentication complete. You may close this window.</p>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ("" + (error && error.message || error)).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Drive Auth Failed</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-login',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Google authentication failed. You may close this window.</p>
      </body>
      </html>
    `);
  }
});


///////////////////////////////////////////////////
//////////    UNLAYER MUX UPLOAD    ///////////////
///////////////////////////////////////////////////

app.options('/unlayer_editor_mux_upload', (req, res) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.set('Access-Control-Allow-Headers', 'Content-Type');
  res.status(204).end();
});

app.post('/unlayer_editor_mux_upload', async (req, res) => {
  try {
    const { filename, mimetype } = req.body || {};
    if (!filename) return res.status(400).json({ error: "Missing filename" });
    // Optionally validate file extension or mimetype

    // 1. Create Mux Direct Upload (get upload URL and asset ID)
    const external_id = randomUUID();

    const response = await fetch('https://api.mux.com/video/v1/uploads', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Basic ' + Buffer.from(`${MUX_TOKEN_ID}:${MUX_TOKEN_SECRET}`).toString('base64')
      },
      body: JSON.stringify({
        new_asset_settings: {
          playback_policies: ['public'],
          passthrough: filename,
          meta: { external_id }
        },
        cors_origin: "*"
      })
    });

    if (!response.ok) {
      const text = await response.text();
      throw new Error(`MUX upload create failed: ${response.status}: ${text}`);
    }

    const json = await response.json();
    const { url: upload_url, id: upload_id } = json.data || {};

    // 2. Respond with upload_url and id. Frontend should upload using a PUT to that URL.
    res.status(200).json({
      ok: true,
      upload_url,
      upload_id,
      external_id
    });
  } catch (e) {
    console.error('unlayer_editor_mux_upload error:', e);
    res.status(500).json({ error: e.message });
  }
});


// (Requires Mux Node SDK or fetch)
app.get('/unlayer_mux_upload_status', async (req, res) => {
  try {
    const { upload_id } = req.query;
    if (!upload_id) return res.status(400).json({ error: "Missing upload_id" });
    // Query Mux Direct Uploads API to get the associated asset
    const response = await fetch('https://api.mux.com/video/v1/uploads/' + upload_id, {
      headers: {
        'Authorization': 'Basic ' + Buffer.from(`${MUX_TOKEN_ID}:${MUX_TOKEN_SECRET}`).toString('base64')
      }
    });
    if (!response.ok) throw new Error("Mux status error");
    const data = await response.json();
    const upload = data.data;
    if (upload.asset_id) {
      // now get the playback ID!
      const assetResp = await fetch('https://api.mux.com/video/v1/assets/' + upload.asset_id, {
        headers: {
          'Authorization': 'Basic ' + Buffer.from(`${MUX_TOKEN_ID}:${MUX_TOKEN_SECRET}`).toString('base64')
        }
      });
      const assetData = await assetResp.json();
      const asset = assetData.data;
      if (asset.playback_ids && asset.playback_ids[0]) {
        // Return the ready-to-play Mux "Playback URL!"
        res.json({
          playback_id: asset.playback_ids[0].id,
          playback_url: `https://stream.mux.com/${asset.playback_ids[0].id}.m3u8`,
          status: asset.status
        });
        return;
      }
    }
    // Not ready yet
    res.json({ status: upload.status });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});



///////////////////////////////////////////////////
///////////         GPT        /////////////////
///////////////////////////////////////////////////

app.post("/gpt", async (req, res) => {
  const { prompt, instructions } = req.body;
  if (!prompt) return res.status(400).json({ error: "No prompt" });

  // Build API payload
  const payload = {
    model: "gpt-4.1",
    input: prompt,
    tools: [{ type: "web_search_preview" }]
  };
  // Only add `instructions` if it exists
  if (instructions) {
    payload.instructions = instructions;
  }

  try {
    const openaiRes = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + process.env.OPENAI_API_KEY
      },
      body: JSON.stringify(payload)
    });

    const data = await openaiRes.json();
    // Find the "message" type output
    const messageOutput = data.output?.find(item => item.type === "message");
    // Find the content (text) in the message output
    const outputText = messageOutput?.content?.find(c => c.type === "output_text")?.text || "";

    res.json({ content: outputText });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});


///////////////////////////////////////////////////
///////////      MUX ASSET        /////////////////
///////////////////////////////////////////////////

app.put('/mux/assets/:asset_id/master-access', async (req, res) => {
  const asset_id = req.params.asset_id;
  const muxRes = await fetch(`https://api.mux.com/video/v1/assets/${asset_id}/master-access`, {
    method: 'PUT',
    headers: {
      'Authorization': 'Basic ' + Buffer.from(`${MUX_TOKEN_ID}:${MUX_TOKEN_SECRET}`).toString('base64'),
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: JSON.stringify(req.body)
  });
  const data = await muxRes.json();
  res.json(data);
});

app.get('/mux/assets/:asset_id', async (req, res) => {
  const asset_id = req.params.asset_id;
  const muxRes = await fetch(`https://api.mux.com/video/v1/assets/${asset_id}`, {
    headers: {
      'Authorization': 'Basic ' + Buffer.from(`${MUX_TOKEN_ID}:${MUX_TOKEN_SECRET}`).toString('base64'),
      'Accept': 'application/json'
    }
  });
  const data = await muxRes.json();
  res.json(data);
});



///////////////////////////////////////////////////
///////////      DNS Records      /////////////////
///////////////////////////////////////////////////

app.get('/dns', async (req, res) => {
  const { domain } = req.query;

  if (!domain) {
    return res.status(400).json({ error: 'Domain parameter is required' });
  }

  try {
    // Perform lookups in parallel
    const [a, aaaa, mx, txt, ns, cname, soa] = await Promise.allSettled([
      dns.resolve4(domain).catch(() => null), // A Records
      dns.resolve6(domain).catch(() => null), // AAAA Records
      dns.resolveMx(domain).catch(() => null), // MX Records
      dns.resolveTxt(domain).catch(() => null), // TXT Records
      dns.resolveNs(domain).catch(() => null), // NS Records
      dns.resolveCname(domain).catch(() => null), // CNAME Records
      dns.resolveSoa(domain).catch(() => null)  // SOA Records
    ]);

    res.json({
      domain,
      records: {
        A: a.value,
        AAAA: aaaa.value,
        MX: mx.value,
        TXT: txt.value ? txt.value.flat() : null, // Flatten array of arrays
        NS: ns.value,
        CNAME: cname.value,
        SOA: soa.value
      }
    });

  } catch (error) {
    // If the domain itself is invalid or completely unresolvable
    res.status(500).json({ error: `DNS lookup failed: ${error.message}` });
  }
});



///////////////////////////////////////////////////
///////////      Request Headers  /////////////////
///////////////////////////////////////////////////

app.all('/debug/headers', (req, res) => {
  // 1. Explicitly pull out all variables related to "where this came from"
  const originInfo = {
    exact_origin_header: req.headers.origin || "Not provided",
    referer_header: req.headers.referer || req.headers.referrer || "Not provided",
    host_header: req.headers.host || "Not provided",
    express_ip: req.ip,
    x_forwarded_for: req.headers['x-forwarded-for'] || "Not provided",
    x_real_ip: req.headers['x-real-ip'] || "Not provided",
    user_agent: req.headers['user-agent'] || "Not provided"
  };

  console.log('=== WHERE DID THIS COME FROM? ===');
  console.log(JSON.stringify(originInfo, null, 2));
  console.log('=== FULL INCOMING HEADERS ===');
  console.log(JSON.stringify(req.headers, null, 2));
  console.log('================================');

  // 2. Send it back to the client
  res.status(200).json({
    ok: true,
    message: 'If origin/referer are "Not provided", the client simply did not send them.',
    where_it_came_from: originInfo,
    all_raw_headers: req.headers
  });
});



///////////////////////////////////////////////////
//   Facebook Business Pages OAuth (CRM Setup)   //
///////////////////////////////////////////////////

const CONFIG_FACEBOOK_PAGES = {
  DEFAULT_APP_ID: process.env.FACEBOOK_BUSINESS_APP_ID,
  DEFAULT_APP_SECRET: process.env.FACEBOOK_BUSINESS_APP_SECRET,
  DEFAULT_CONFIG_ID: process.env.FACEBOOK_BUSINESS_LOGIN_CONFIG_ID,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '15m', // 15 minutes allows users time to create a page mid-flow
  COOKIE_NAME: 'facebook_pages_state'
};

// Helper: Get Dynamic Credentials & Domain specifically for the Pages route
async function getFacebookPagesCredentials(memberUniqueId) {
  let credentials = {
    appId: CONFIG_FACEBOOK_PAGES.DEFAULT_APP_ID,
    appSecret: CONFIG_FACEBOOK_PAGES.DEFAULT_APP_SECRET,
    configId: CONFIG_FACEBOOK_PAGES.DEFAULT_CONFIG_ID,
    redirectUri: `https://${CONFIG_FACEBOOK_PAGES.DEFAULT_DOMAIN}/login/facebook-pages/oauth/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_facebook_business_login_credentials", {
  //     method: "POST",
  //     headers: { 
  //       "Content-Type": "application/json",
  //       "Authorization": `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
  //     },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.app_id && data.app_secret) {
  //         credentials.appId = data.app_id;
  //         credentials.appSecret = data.app_secret;
  //       }
  //       if (data.configuration_id) {
  //         credentials.configId = data.configuration_id;
  //       }
  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/facebook-pages/oauth/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Facebook Pages Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== State Token utils ====
function generateFbPagesStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_FACEBOOK_PAGES.JWT_SECRET, { expiresIn: CONFIG_FACEBOOK_PAGES.TOKEN_EXPIRY });
}
function verifyFbPagesStateToken(token) {
  try {
    return jwt.verify(token, CONFIG_FACEBOOK_PAGES.JWT_SECRET);
  } catch {
    return null;
  }
}

// ==== 1. FACEBOOK PAGES LOGIN START ====
app.get('/login/facebook-pages/oauth', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  const creds = await getFacebookPagesCredentials(member_unique_id);

  if (!creds.configId) {
      return res.status(500).json({ error: 'Missing configuration_id. Please ensure it is set in your environment variables or returned by the Bubble API.' });
  }

  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/facebook-pages/oauth?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  const stateToken = generateFbPagesStateToken(origin, member_unique_id);
  res.cookie(CONFIG_FACEBOOK_PAGES.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 900000 // 15 minutes
  });

  // v25.0 Graph API with config_id and passing state directly in the URL
  const authUrl = `https://www.facebook.com/v25.0/dialog/oauth?client_id=${encodeURIComponent(creds.appId)}`
    + `&redirect_uri=${encodeURIComponent(creds.redirectUri)}`
    + `&config_id=${encodeURIComponent(creds.configId)}`
    + `&response_type=code`
    + `&state=${encodeURIComponent(stateToken)}`;

  res.redirect(authUrl);
});

// ==== 2. FACEBOOK PAGES OAUTH CALLBACK ====
app.get('/login/facebook-pages/oauth/callback', async (req, res) => {
  const { code, state } = req.query;
  // Fallback to URL state if cookie is blocked
  const stateToken = req.cookies[CONFIG_FACEBOOK_PAGES.COOKIE_NAME] || state;
  
  const decodedState = verifyFbPagesStateToken(stateToken);
  res.clearCookie(CONFIG_FACEBOOK_PAGES.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    const creds = await getFacebookPagesCredentials(memberUniqueId);

    // Short-lived access token (v25.0)
    const accessResp = await axios.get('https://graph.facebook.com/v25.0/oauth/access_token', {
      params: {
        client_id: creds.appId,
        client_secret: creds.appSecret,
        redirect_uri: creds.redirectUri,
        code
      }
    });
    let access_token = accessResp.data.access_token;

    // Long-lived access token (v25.0)
    const longLivedResp = await axios.get('https://graph.facebook.com/v25.0/oauth/access_token', {
      params: {
        grant_type: 'fb_exchange_token',
        client_id: creds.appId,
        client_secret: creds.appSecret,
        fb_exchange_token: access_token
      }
    });
    access_token = longLivedResp.data.access_token;

    // Fetch Business Pages (v25.0)
    const pagesResp = await axios.get('https://graph.facebook.com/v25.0/me/accounts', {
      params: { access_token }
    });
    
    const userPages = pagesResp.data.data.map(page => ({
      page_id: page.id,
      page_name: page.name,
      page_access_token: page.access_token
    }));

    // PROGRAMMATIC WEBHOOK SUBSCRIPTION (CRITICAL FOR LIVE EVENTS)
    for (const page of userPages) {
      try {
        await axios.post(`https://graph.facebook.com/v25.0/${page.page_id}/subscribed_apps`, null, {
          params: {
            subscribed_fields: 'feed',
            access_token: page.page_access_token
          }
        });
        console.log(`✅ Successfully subscribed webhook to Page: ${page.page_name}`);
      } catch (err) {
        console.error(`❌ Failed to subscribe webhook to Page: ${page.page_name}`, err.response?.data || err.message);
      }
    }

    // Fetch user info (v25.0)
    const userResp = await axios.get('https://graph.facebook.com/v25.0/me', {
      params: { fields: 'id,first_name,last_name,email', access_token }
    });
    const user = userResp.data;

    const infoForJwt = {
      first_name: user.first_name || "",
      last_name: user.last_name || "",
      email: user.email || "",
      facebook_user_id: user.id,
      pages: userPages 
    };

    const loginToken = jwt.sign(infoForJwt, CONFIG_FACEBOOK_PAGES.JWT_SECRET, { expiresIn: CONFIG_FACEBOOK_PAGES.TOKEN_EXPIRY });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Facebook Pages Connection</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-facebook-pages'; 

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('facebookPagesToken', token);
              localStorage.setItem('facebookPagesOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #1877f3; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Connection complete. Closing window...</p>
        <div id="manual-close">
          <p>Connection complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ('' + (error.response?.data?.error?.message || error.message)).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Connection Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-facebook-pages',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== 3. TOKEN INFO ENDPOINT ====
app.get('/login/tokeninfo/facebook-pages', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_FACEBOOK_PAGES.JWT_SECRET);
    res.json({
      first_name: decoded.first_name,
      last_name: decoded.last_name,
      email: decoded.email,
      facebook_user_id: decoded.facebook_user_id,
      pages: decoded.pages,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});


///////////////////////////////////////////////////
//////    FACEBOOK PAGE WEBHOOKS (LEADS)    ///////
///////////////////////////////////////////////////

const crypto = require('crypto');

const FACEBOOK_VERIFY_TOKEN = process.env.FACEBOOK_VERIFY_TOKEN || 'secure_upward_webhook_token_2026';
const BUBBLE_WEBHOOK_RECEIVER = 'https://upward.page/api/1.1/wf/receive_facebook_lead';
const VERCEL_WEBHOOK_RECEIVER = 'https://tryupward.page/api/public/hooks/facebook-pages';

app.get('/webhooks/facebook', (req, res) => {
  console.log('\n=== 🔵 INCOMING WEBHOOK VERIFICATION (GET) ===');
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];

  console.log(`Mode: ${mode}, Token: ${token}, Challenge: ${challenge}`);

  if (mode && token) {
    if (mode === 'subscribe' && token === FACEBOOK_VERIFY_TOKEN) {
      console.log('✅ Facebook Webhook Verified Successfully');
      return res.status(200).send(challenge);
    } else {
      console.error(`❌ Verification Failed. Expected Token: ${FACEBOOK_VERIFY_TOKEN}, Received: ${token}`);
      return res.sendStatus(403);
    }
  }
  return res.sendStatus(400);
});

app.post('/webhooks/facebook', async (req, res) => {
  console.log('\n===================================================');
  console.log('📬 NEW FACEBOOK WEBHOOK EVENT RECEIVED (POST)');
  
  const signature = req.headers['x-hub-signature-256'];
  const fbAppSecret = process.env.FACEBOOK_BUSINESS_APP_SECRET; 

  console.log('➡️ X-Hub-Signature-256:', signature || 'MISSING');

  if (!signature || !fbAppSecret) {
    console.error('❌ Missing Facebook Signature or App Secret');
    return res.sendStatus(401);
  }

  const expectedSignature = 'sha256=' + crypto
    .createHmac('sha256', fbAppSecret)
    .update(req.rawBody)
    .digest('hex');

  if (signature !== expectedSignature) {
    console.error('❌ Signature Validation Failed!');
    console.error(`Expected: ${expectedSignature}`);
    console.error(`Received: ${signature}`);
    return res.sendStatus(403);
  }

  console.log('🔐 Signature validation successful!');

  res.status(200).send('EVENT_RECEIVED');
  console.log('✅ 200 OK EVENT_RECEIVED sent back to Meta');

  const body = req.body;
  
  console.log('\n📦 FULL WEBHOOK PAYLOAD FROM META:');
  console.log(JSON.stringify(body, null, 2));
  console.log('---------------------------------------------------');

  if (body.object === 'page') {
    for (const entry of body.entry) {
      const pageId = entry.id; 
      console.log(`\n📄 Processing events for Page ID: ${pageId}`);

      if (entry.changes) {
        for (const change of entry.changes) {
          console.log(`➡️ Found change on field: [${change.field}]`);
          
          if (change.field === 'feed') {
            const eventData = change.value;
            console.log(`   Item: ${eventData.item}, Verb: ${eventData.verb}`);

            if (eventData.from) {
              if (eventData.from.id === pageId) {
                 console.log(`   ⏭️ Ignoring event: Action was performed by the Page itself.`);
                 continue;
              }

              // Update: Meta v25 uses 'reaction' instead of 'like'
              if (
                (eventData.item === 'comment' && eventData.verb === 'add') ||
                (eventData.item === 'reaction' && eventData.verb === 'add') ||
                (eventData.item === 'share' && eventData.verb === 'add')
              ) {
                
                const interactionString = eventData.item === 'reaction' ? eventData.reaction_type : eventData.item;
                console.log(`   🎯 VALID LEAD TRIGGER: ${eventData.from.name} performed a ${interactionString}`);

                // Dynamically build the direct Facebook link
                let directUrl = `https://www.facebook.com/${pageId}`;
                if (eventData.comment_id) {
                    directUrl = `https://www.facebook.com/${eventData.comment_id}`;
                } else if (eventData.post_id) {
                    directUrl = `https://www.facebook.com/${eventData.post_id}`;
                }

                // If message is missing, provide a descriptive fallback
                let defaultMessage = `User left a comment.`;
                if (eventData.item === 'reaction') defaultMessage = `User reacted with a ${eventData.reaction_type}.`;
                if (eventData.item === 'share') defaultMessage = `User shared a post.`;

                const leadData = {
                  page_id: pageId,
                  lead_name: eventData.from.name,
                  lead_facebook_id: eventData.from.id,
                  message: eventData.message || defaultMessage, 
                  post_id: eventData.post_id || null,
                  comment_id: eventData.comment_id || null,
                  facebook_url: directUrl, 
                  interaction_type: interactionString, 
                  timestamp: eventData.created_time
                };

                console.log('\n📤 PREPARING TO FORWARD EVENT DATA:');
                console.log(JSON.stringify(leadData, null, 2));

                // -------------------------------------------------------------
                // 1. SEND TO BUBBLE
                // -------------------------------------------------------------
                // try {
                //   console.log('\n📤 Sending lead to Bubble...');
                //   const bubbleResponse = await fetch(BUBBLE_WEBHOOK_RECEIVER, {
                //     method: 'POST',
                //     headers: {
                //       'Content-Type': 'application/json',
                //       'Authorization': `Bearer ${process.env.BUBBLE_AUTH_SECRET}` 
                //     },
                //     body: JSON.stringify(leadData)
                //   });

                //   if (!bubbleResponse.ok) {
                //     const errorText = await bubbleResponse.text();
                //     console.error(`❌ HTTP ERROR: Bubble rejected the request. Status: ${bubbleResponse.status}`);
                //     console.error(`Bubble Error Details: ${errorText}`);
                //   } else {
                //     const successData = await bubbleResponse.json();
                //     console.log(`🚀 SUCCESS! Bubble successfully received the lead.`);
                //     console.log(`Bubble Response:`, successData);
                //   }
                // } catch (error) {
                //   console.error('❌ NETWORK ERROR: Failed to communicate with Bubble API:', error.message);
                // }

                // -------------------------------------------------------------
                // 2. SEND TO VERCEL
                // -------------------------------------------------------------
                try {
                  console.log('\n📤 Sending lead to Vercel...');
                  const vercelResponse = await fetch(VERCEL_WEBHOOK_RECEIVER, {
                    method: 'POST',
                    headers: {
                      'Content-Type': 'application/json',
                      'x-companion-secret': `${process.env.FACEBOOK_VERIFY_TOKEN}`
                    },
                    body: JSON.stringify(leadData)
                  });

                  if (!vercelResponse.ok) {
                    const errorText = await vercelResponse.text();
                    console.error(`❌ HTTP ERROR: Vercel rejected the request. Status: ${vercelResponse.status}`);
                    console.error(`Vercel Error Details: ${errorText}`);
                  } else {
                    // Try to parse JSON safely, or fallback to text if it's not JSON
                    let responseContent;
                    try {
                      responseContent = await vercelResponse.json();
                    } catch {
                      responseContent = await vercelResponse.text();
                    }
                    console.log(`🚀 SUCCESS! Vercel successfully received the lead.`);
                    console.log(`Vercel Response:`, responseContent);
                  }
                } catch (error) {
                  console.error('❌ NETWORK ERROR: Failed to communicate with Vercel API:', error.message);
                }

              } else {
                console.log(`   ⏭️ Ignoring event: ${eventData.item}/${eventData.verb} does not match target triggers.`);
              }
            } else {
               console.log(`   ⏭️ Ignoring event: No 'from' object found (Anonymous action).`);
            }
          }
        }
      }
    }
  } else {
    console.log(`⏭️ Ignoring webhook: Object type is '${body.object}', not 'page'.`);
  }
});



///////////////////////////////////////////////////
///////////     iCal Generator    /////////////////
///////////////////////////////////////////////////

// Helper for DTSTAMP (Always needs to be current time in UTC)
function getCurrentIcalUtc() {
  return new Date().toISOString().replace(/[-:]/g, '').split('.')[0] + 'Z';
}

// Helper to keep the EXACT time passed from Bubble without any JS timezone shifting
function formatExactLocalTime(dateString) {
  // 1. Remove hyphens and colons
  let cleaned = dateString.replace(/[-:]/g, '');
  // 2. Remove decimals/milliseconds and the trailing 'Z' if present
  cleaned = cleaned.split('.')[0].replace('Z', '');
  return cleaned; // Returns exactly like: 20260529T090000
}

// ADVANCED HELPER: Convert HTML to plain text with proper spacing and link parsing
function parseHtmlToPlain(html) {
  if (!html) return '';

  let text = html;

  // 1. Format Hyperlinks (Now handles both quoted href="..." and unquoted href=...)
  text = text.replace(/<a\s+[^>]*href\s*=\s*(?:["']([^"']+)["']|([^"'\s>]+))[^>]*>(.*?)<\/a>/gi, (match, quotedUrl, unquotedUrl, linkText) => {
    // Pick whichever URL matched (quoted or unquoted)
    const url = quotedUrl || unquotedUrl;
    const cleanUrl = url.trim();
    // Strip any nested tags inside the link text (like bold/italics) just in case
    const cleanText = linkText.replace(/<[^>]+>/g, '').trim(); 
    
    // If the text is empty or exactly the same as the URL, just return the URL
    if (!cleanText || cleanText === cleanUrl) {
      return cleanUrl;
    }
    // Otherwise, return "Text: URL"
    return `${cleanText}: ${cleanUrl}`;
  });

  // 2. Standard Formatting & Stripping
  text = text
    .replace(/\\n/g, '\n')                 // <--- ADDED THIS LINE: Converts literal '\n' strings to actual newlines
    .replace(/\\r/g, '')                   // <--- ADDED THIS LINE: Cleans up literal carriage returns just in case
    .replace(/<br\s*[\/]?>/gi, '\n')       // Convert <br> to newline
    .replace(/<\/p>\s*<p[^>]*>/gi, '\n\n') // Convert paragraph breaks to double newline
    .replace(/<\/p>/gi, '\n')              // End of paragraph to newline
    .replace(/<p[^>]*>/gi, '')             // Remove opening paragraph tags (handles <p class="...">)
    .replace(/<[^>]+>/g, '')               // Strip all remaining HTML tags (b, i, span, etc.)
    .replace(/&nbsp;/g, ' ')               // Decode HTML spaces
    .replace(/&amp;/g, '&')                // Decode ampersands
    .replace(/&lt;/g, '<')                 // Decode <
    .replace(/&gt;/g, '>')                 // Decode >
    .replace(/\n\s*\n\s*\n/g, '\n\n')      // <--- ADDED THIS LINE: Prevents massive ugly gaps by capping at double newlines
    .trim();                               // Clean up leading/trailing whitespace

  return text;
}


// HELPER: Refine HTML for X-ALT-DESC strict formatting
function refineHtmlForIcal(html) {
  if (!html) return '';
  
  // 1. Convert newlines (\n) or literal string "\n" into <br> tags so HTML spacing works
  let cleanHtml = html
    .replace(/\\n/g, '<br>') // Handles literal '\n' string
    .replace(/\n/g, '<br>')  // Handles actual newline characters
    .replace(/\r/g, '');     // Removes carriage returns to keep iCal syntax valid
    
  return `<!DOCTYPE HTML><HTML><BODY>${cleanHtml}</BODY></HTML>`;
}

app.post('/generate_ical', async (req, res) => {
  try {
    const { 
      title, 
      description, 
      start_time, 
      end_time, 
      organizer_name, 
      organizer_email, 
      attendee_name,
      attendee_email,  
      guests = [],     
      location, 
      member_unique_id,
      booking_unique_id,
      method = 'REQUEST', 
      attendee_status = 'NEEDS-ACTION', 
      sequence,
      timezone_id, // e.g., "Asia/Tashkent"
      version      // <--- ADD THIS: e.g., "version-test" or empty for live
    } = req.body;

    if (!title || !start_time || !end_time || !organizer_email || !booking_unique_id) {
      return res.status(400).json({ error: "title, start_time, end_time, organizer_email, and booking_unique_id are required" });
    }

    const icalMethod = method.toUpperCase();
    const icalStatus = icalMethod === 'CANCEL' ? 'CANCELLED' : 'CONFIRMED';
    const icalSequence = sequence !== undefined ? sequence : (icalMethod === 'CANCEL' ? '1' : '0'); 
    const partStat = attendee_status.toUpperCase();

    // Process Descriptions
    const descriptionPlainText = parseHtmlToPlain(description);
    const descriptionHtml = refineHtmlForIcal(description);

    // Build Attendees List
    let attendeeLines = [];

    if (attendee_email) {
      const mainCnPrefix = attendee_name ? `;CN=${attendee_name}:` : ':';
      attendeeLines.push(`ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=${partStat};RSVP=TRUE${mainCnPrefix}mailto:${attendee_email}`);
    }

    if (Array.isArray(guests) && guests.length > 0) {
      guests.forEach(guest => {
        if (guest.email) {
          const guestCnPrefix = guest.name ? `;CN=${guest.name}:` : ':';
          attendeeLines.push(`ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=${partStat};RSVP=TRUE${guestCnPrefix}mailto:${guest.email}`);
        }
      });
    }

    const dtStartLine = timezone_id 
      ? `DTSTART;TZID=${timezone_id}:${formatExactLocalTime(start_time)}`
      : `DTSTART:${formatExactLocalTime(start_time)}Z`; 
      
    const dtEndLine = timezone_id 
      ? `DTEND;TZID=${timezone_id}:${formatExactLocalTime(end_time)}`
      : `DTEND:${formatExactLocalTime(end_time)}Z`;

    // ---> CREATE COMPOSITE UID WITH VERSION <---
    // If a version is passed, append it. Otherwise, just use the booking ID.
    const compositeUid = version ? `${booking_unique_id}__V__${version}` : booking_unique_id;

    // Construct the iCal string
    const icsContent = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//Upward//EN',
      'CALSCALE:GREGORIAN',
      `METHOD:${icalMethod}`, 
      'BEGIN:VEVENT',
      `UID:${compositeUid}`, // <--- USE THE COMPOSITE UID HERE
      `DTSTAMP:${getCurrentIcalUtc()}`,
      dtStartLine,
      dtEndLine,
      `SUMMARY:${title}`,
      `DESCRIPTION:${descriptionPlainText.replace(/\n/g, '\\n')}`, 
      `X-ALT-DESC;FMTTYPE=text/html:${descriptionHtml}`,           
      location ? `LOCATION:${location}` : '',
      `ORGANIZER;CN=${organizer_name}:mailto:${organizer_email}`,
      ...attendeeLines, 
      `STATUS:${icalStatus}`, 
      `SEQUENCE:${icalSequence}`,
      // --- ADDED 15 MINUTE REMINDER (VALARM) ---
      'BEGIN:VALARM',
      'ACTION:DISPLAY',
      'DESCRIPTION:Reminder',
      'TRIGGER:-PT15M',
      'END:VALARM',
      // -----------------------------------------
      'END:VEVENT',
      'END:VCALENDAR'
    ].filter(Boolean).join('\r\n');

    // Create Buffer and Upload
    const buffer = Buffer.from(icsContent, 'utf-8');
    const base64String = buffer.toString('base64');

    // We can still use the normal booking_unique_id for the filename so it stays clean
    const wasabiConfig = await getWasabiCredentials(member_unique_id);
    const s3Client = createS3Client(wasabiConfig);
    const wasabiKey = `icals/${Date.now()}_${booking_unique_id}.ics`;

    const command = new PutObjectCommand({
      Bucket: wasabiConfig.bucket,
      Key: wasabiKey,
      Body: buffer,
      ContentType: 'text/calendar',
      ACL: 'public-read'
    });

    await s3Client.send(command);

    const regionStr = wasabiConfig.region ? `.${wasabiConfig.region}` : '';
    let fileUrl = wasabiConfig.endpoint.includes('wasabisys.com') 
      ? `https://${wasabiConfig.bucket}.s3${regionStr}.wasabisys.com/${wasabiKey}`
      : `${wasabiConfig.endpoint}/${wasabiConfig.bucket}/${wasabiKey}`;

    const linkStart = timezone_id ? formatExactLocalTime(start_time) : `${formatExactLocalTime(start_time)}Z`;
    const linkEnd = timezone_id ? formatExactLocalTime(end_time) : `${formatExactLocalTime(end_time)}Z`;
    const ctzParam = timezone_id ? `&ctz=${encodeURIComponent(timezone_id)}` : '';
    const safeLoc = encodeURIComponent(location || '');
    const safeTitle = encodeURIComponent(title || '');
    const safeDesc = encodeURIComponent(descriptionPlainText || '');

    const googleLink = `https://calendar.google.com/calendar/render?action=TEMPLATE&text=${safeTitle}&dates=${linkStart}/${linkEnd}&details=${safeDesc}&location=${safeLoc}${ctzParam}`;
    const outlookLink = `https://outlook.live.com/calendar/0/deeplink/compose?path=/calendar/action/compose&rru=addevent&subject=${safeTitle}&startdt=${linkStart}&enddt=${linkEnd}&body=${safeDesc}&location=${safeLoc}`;
    const yahooLink = `https://calendar.yahoo.com/?v=60&view=d&type=20&title=${safeTitle}&st=${linkStart}&et=${linkEnd}&desc=${safeDesc}&in_loc=${safeLoc}`;

    res.status(200).json({
      ok: true,
      booking_unique_id: booking_unique_id,
      method: icalMethod,
      sequence: icalSequence,
      file_url: fileUrl,
      base64: base64String,
      add_to_google_link: googleLink,
      add_to_outlook_link: outlookLink,
      add_to_yahoo_link: yahooLink,
      description_plain_text: descriptionPlainText,
      description_html: descriptionHtml
    });

  } catch (error) {
    console.error('iCal Generation Error:', error);
    res.status(500).json({ error: error.message });
  }
});



///////////////////////////////////////////////////
//////  SendGrid Inbound Parse (RSVP Webhook) /////
///////////////////////////////////////////////////

app.post('/webhooks/sendgrid/inbound_parse', (req, res) => {
  res.status(200).send('OK'); 

  const form = new formidable.IncomingForm({
    multiples: true,
    keepExtensions: true,
  });

  form.parse(req, async (err, fields, files) => {
    if (err) {
      console.error('Error parsing SendGrid webhook:', err);
      return;
    }

    try {
      console.log('=== INBOUND WEBHOOK FIRED ===');

      let headerSenderEmail = '';
      if (fields.from) {
        const fromField = Array.isArray(fields.from) ? fields.from[0] : fields.from;
        const emailMatch = fromField.match(/<([^>]+)>/) || fromField.match(/([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)/);
        headerSenderEmail = emailMatch ? emailMatch[1].trim().toLowerCase() : fromField.trim().toLowerCase();
      }

      let icsContent = null;
      let filepathToCleanup = null;

      for (const key of Object.keys(files)) {
        const fileObj = Array.isArray(files[key]) ? files[key][0] : files[key];
        const filename = (fileObj.originalFilename || '').toLowerCase();
        const mimetype = (fileObj.mimetype || '').toLowerCase();

        if (filename.endsWith('.ics') || filename.endsWith('.vcs') || mimetype.includes('calendar')) {
          filepathToCleanup = fileObj.filepath;
          icsContent = await fs.readFile(fileObj.filepath, 'utf8');
          break;
        }
      }

      if (!icsContent) {
        for (const key of Object.keys(fields)) {
          const val = Array.isArray(fields[key]) ? fields[key][0] : fields[key];
          if (typeof val === 'string' && val.includes('BEGIN:VCALENDAR') && val.includes('UID:')) {
            icsContent = val;
            break;
          }
        }
      }

      if (!icsContent) {
        console.log(`No iCal data found in email from ${headerSenderEmail}. Ignoring.`);
        return;
      }
      
      icsContent = icsContent.replace(/\r?\n[ \t]/g, '');

      const uidMatch = icsContent.match(/UID:(.+)/i);
      const partstatMatch = icsContent.match(/PARTSTAT=([A-Z-]+)/i);

      if (!uidMatch || !partstatMatch) {
        console.log(`Could not find UID or PARTSTAT in the reply from ${headerSenderEmail}.`);
        if (filepathToCleanup) await fs.unlink(filepathToCleanup).catch(() => {});
        return;
      }

      const rawUid = uidMatch[1].trim();
      const status = partstatMatch[1].trim().toLowerCase();

      // ---> PARSE VERSION FROM THE COMPOSITE UID <---
      let unique_id = rawUid;
      let targetVersion = "";

      if (rawUid.includes('__V__')) {
        const parts = rawUid.split('__V__');
        unique_id = parts[0];
        targetVersion = parts[1];

        if (targetVersion === 'null' || targetVersion === 'undefined') {
          targetVersion = "";
        }
      }

      // 5. EXTRACT EMAIL AND NAME FROM iCAL DATA
      let finalAttendeeEmail = headerSenderEmail;
      let finalAttendeeName = ""; 
      
      const attendeeMatch = icsContent.match(/ATTENDEE.*?[mM][aA][iI][lL][tT][oO]:([^\s;]+)/i);
      if (attendeeMatch && attendeeMatch[1]) {
        finalAttendeeEmail = attendeeMatch[1].trim().toLowerCase().replace(/["']/g, '');
      }

      const cnMatch = icsContent.match(/CN=([^:;]+)/i);
      if (cnMatch && cnMatch[1]) {
        finalAttendeeName = cnMatch[1].trim();
      }

      console.log(`>>> FINAL PAYLOAD TO BUBBLE: RSVP ${status} | UID ${unique_id} | VERSION ${targetVersion || 'LIVE'} | EMAIL ${finalAttendeeEmail} <<<`);

      // ---> CONSTRUCT ENDPOINTS <---
      
      // V1 Endpoint (upward.page) - Still respects versioning
      const BUBBLE_RSVP_ENDPOINT_V1 = targetVersion 
        ? `https://upward.page/${targetVersion}/api/1.1/wf/update_ical_rsvp`
        : `https://upward.page/api/1.1/wf/update_ical_rsvp`;
      
      // V2 Endpoint (tryupward.page) - Always static, no version subpath
      const BUBBLE_RSVP_ENDPOINT_V2 = `https://tryupward.page/api/public/hooks/rsvp`;

      const payload = {
        booking_unique_id: unique_id, 
        status: status,
        attendee_email: finalAttendeeEmail,
        attendee_name: finalAttendeeName  
      };

      // Send requests to both platforms concurrently
      console.log(`Dispatching webhooks...`);
      const results = await Promise.allSettled([
        // fetch(BUBBLE_RSVP_ENDPOINT_V1, {
        //   method: "POST",
        //   headers: { "Content-Type": "application/json" },
        //   body: JSON.stringify(payload)
        // }).then(res => ({ label: 'V1 App', status: res.status })),

        fetch(BUBBLE_RSVP_ENDPOINT_V2, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        }).then(res => ({ label: 'V2 App', status: res.status }))
      ]);

      // Log results of the dispatches
      results.forEach((result) => {
        if (result.status === 'fulfilled') {
          console.log(`Webhook successfully sent to ${result.value.label} (Status: ${result.value.status})`);
        } else {
          console.error(`Failed to send webhook:`, result.reason);
        }
      });

      // 7. Cleanup
      if (filepathToCleanup) {
        await fs.unlink(filepathToCleanup).catch(() => {});
      }

    } catch (error) {
      console.error('Error processing inbound RSVP:', error);
    }
  });
});




///////////////////////////////////////////////////
///////////   Generate Website FAQs   /////////////
///////////////////////////////////////////////////

app.post('/api/generate-faqs', async (req, res) => {
  const { scraped_text } = req.body;

  if (!scraped_text) {
    return res.status(400).json({ error: "Please provide scraped_text." });
  }

  // Build the OpenAI Responses API payload
  const payload = {
    model: "gpt-4o-mini",
    input: [
      {
        role: "system",
        content: "You are an expert knowledge-base architect. You will receive raw, scraped text from a company's website. Your job is to extract EVERY piece of useful information (what they do, pricing, features, target audience, policies, contact info) and formulate them into Frequently Asked Questions.\n\nCRITICAL FORMATTING RULES:\nYou MUST output the final result as a single continuous text string using EXACTLY these custom delimiters:\n- Use `#:#` to separate the Number, Title (Question), and Description (Answer).\n- Use `####` to separate each row (each FAQ).\n\nEXAMPLE FORMAT:\n1#:#What is your refund policy?#:#We offer a 30-day money back guarantee.####2#:#How much does the Pro plan cost?#:#The Pro plan is $49/month.\n\nDo not include any line breaks, extra spaces, or markdown outside of this exact format."
      },
      {
        role: "user",
        content: scraped_text
      }
    ],
    text: {
      format: {
        type: "json_schema",
        name: "website_knowledge",
        strict: true,
        schema: {
          type: "object",
          properties: {
            faq_data: { 
              type: "string", 
              description: "The full list of FAQs formatted strictly with #:# and #### delimiters." 
            }
          },
          required: ["faq_data"],
          additionalProperties: false
        }
      }
    }
  };

  try {
    const openaiRes = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + process.env.OPENAI_API_KEY
      },
      body: JSON.stringify(payload)
    });

    if (!openaiRes.ok) {
      const errorText = await openaiRes.text();
      throw new Error(`OpenAI API Error: ${openaiRes.status} - ${errorText}`);
    }

    const data = await openaiRes.json();
    
    // Find the message output block
    const messageOutput = data.output?.find(item => item.type === "message");
    // Extract the raw stringified JSON text
    const outputText = messageOutput?.content?.find(c => c.type === "output_text")?.text || "{}";
    
    // Parse the stringified JSON into a real JavaScript object
    const parsedData = JSON.parse(outputText);

    // Send the clean faq_data string straight back to Bubble
    res.status(200).json({ 
      success: true, 
      faq_data: parsedData.faq_data || ""
    });

  } catch (error) {
    console.error("FAQ Generation Error:", error);
    res.status(500).json({ error: error.message });
  }
});



///////////////////////////////////////////////////
///////////    Coalias Route Copier   /////////////
///////////////////////////////////////////////////

const COALIAS_API_KEY = process.env.COALIAS_API_KEY;

app.post('/coalias/copy-routes', express.json(), async (req, res) => {
  const { domain_to_copy_from, domain_to_copy_to } = req.body;

  // Validate that both source and destination domains are provided
  if (!domain_to_copy_from || !domain_to_copy_to) {
    return res.status(400).json({ 
      error: 'Both domain_to_copy_from and domain_to_copy_to parameters are required.' 
    });
  }

  // Ensure authorization key is present in environment
  if (!COALIAS_API_KEY) {
    return res.status(500).json({ 
      error: 'COALIAS_API_KEY is missing from the server environment configuration.' 
    });
  }

  try {
    console.log(`[Coalias] Fetching routes from source: ${domain_to_copy_from}`);

    // 1. Fetch existing routes from the source domain
    const getUrl = `https://api.coalias.com/domains/${encodeURIComponent(domain_to_copy_from)}/rules?type=routes`;
    const getResponse = await fetch(getUrl, {
      method: 'GET',
      headers: {
        'accept': 'application/json',
        'Authorization': COALIAS_API_KEY
      }
    });

    if (!getResponse.ok) {
      const errorText = await getResponse.text();
      throw new Error(`Failed to retrieve source routes (${getResponse.status}): ${errorText}`);
    }

    const sourceData = await getResponse.json();
    const routesList = sourceData.list || [];

    if (routesList.length === 0) {
      return res.status(200).json({
        ok: true,
        message: 'No routes were found on the source domain to copy.',
        copied_count: 0
      });
    }

    console.log(`[Coalias] Found ${routesList.length} route(s). Processing batches...`);

    // 2. Group routes into batches of maximum 10,000 entries
    const BATCH_LIMIT = 10000;
    const batches = [];
    for (let i = 0; i < routesList.length; i += BATCH_LIMIT) {
      batches.push(routesList.slice(i, i + BATCH_LIMIT));
    }

    const migrationResults = [];

    // 3. Process each batch, convert to CSV, and submit to Coalias bulk endpoint
    for (let i = 0; i < batches.length; i++) {
      const currentBatch = batches[i];
      
      // Initialize CSV payload with headers
      let csvContent = 'source,destination,type\n';
      
      currentBatch.forEach(route => {
        const sourcePath = route.source || '';
        const destinationPath = route.payload?.destination || '';
        
        // Escape quotes safely in paths for CSV format integrity
        const escapedSource = sourcePath.replace(/"/g, '""');
        const escapedDestination = destinationPath.replace(/"/g, '""');
        
        csvContent += `"${escapedSource}","${escapedDestination}",auto\n`;
      });

      console.log(`[Coalias] Sending batch ${i + 1}/${batches.length} containing ${currentBatch.length} routes.`);

      const putUrl = `https://api.coalias.com/domains/${encodeURIComponent(domain_to_copy_to)}/rules/routes/bulk`;
      const putResponse = await fetch(putUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': 'text/csv',
          'Authorization': COALIAS_API_KEY
        },
        body: csvContent
      });

      const responseText = await putResponse.text();
      
      if (!putResponse.ok) {
        throw new Error(`Failed to process bulk upload for batch ${i + 1} (${putResponse.status}): ${responseText}`);
      }

      try {
        migrationResults.push(JSON.parse(responseText));
      } catch (parseError) {
        migrationResults.push({ message: responseText });
      }
    }

    res.status(200).json({
      ok: true,
      message: `Successfully migrated ${routesList.length} route(s) across ${batches.length} batch(es).`,
      details: migrationResults
    });

  } catch (error) {
    console.error('[Coalias Copy Routes Error]:', error);
    res.status(500).json({ error: error.message });
  }
});


///////////////////////////////////////////////////
///////////   Coalias System Route Shift  /////////
///////////////////////////////////////////////////

app.post('/coalias/update-system-routes', express.json(), async (req, res) => {
  const { domain_name, route } = req.body;

  // Validate parameters
  if (!domain_name || !route) {
    return res.status(400).json({ 
      error: 'Both domain_name and route (destination path) parameters are required.' 
    });
  }

  // Ensure authorization key is present in environment
  if (!COALIAS_API_KEY) {
    return res.status(500).json({ 
      error: 'COALIAS_API_KEY is missing from the server environment configuration.' 
    });
  }

  try {
    console.log(`[Coalias] Fetching all routes for: ${domain_name}`);

    // 1. Fetch all routes for the specified domain
    const getUrl = `https://api.coalias.com/domains/${encodeURIComponent(domain_name)}/rules?type=routes`;
    const getResponse = await fetch(getUrl, {
      method: 'GET',
      headers: {
        'accept': 'application/json',
        'Authorization': COALIAS_API_KEY
      }
    });

    if (!getResponse.ok) {
      const errorText = await getResponse.text();
      throw new Error(`Failed to retrieve rules (${getResponse.status}): ${errorText}`);
    }

    const sourceData = await getResponse.json();
    const routesList = sourceData.list || [];

    // 2. Filter for routes where the source path ends with "/system" (e.g., "/john/system")
    const systemRoutes = routesList.filter(item => {
      const source = item.source || '';
      return source.endsWith('/system');
    });

    if (systemRoutes.length === 0) {
      return res.status(200).json({
        ok: true,
        message: 'No system routes ending with "/system" were found to update.',
        updated_count: 0
      });
    }

    console.log(`[Coalias] Found ${systemRoutes.length} system route(s) to shift to destination: ${route}`);

    // 3. Batch system routes in groups of 10,000 for safe bulk insertion
    const BATCH_LIMIT = 10000;
    const batches = [];
    for (let i = 0; i < systemRoutes.length; i += BATCH_LIMIT) {
      batches.push(systemRoutes.slice(i, i + BATCH_LIMIT));
    }

    const migrationResults = [];

    // 4. Generate CSV and process the bulk uploads
    for (let i = 0; i < batches.length; i++) {
      const currentBatch = batches[i];
      let csvContent = 'source,destination,type\n';

      currentBatch.forEach(item => {
        const sourcePath = item.source;
        // Escape quotes safely in paths for CSV integrity
        const escapedSource = sourcePath.replace(/"/g, '""');
        const escapedDestination = route.replace(/"/g, '""');

        csvContent += `"${escapedSource}","${escapedDestination}",auto\n`;
      });

      console.log(`[Coalias] Shifting batch ${i + 1}/${batches.length} containing ${currentBatch.length} routes.`);

      const putUrl = `https://api.coalias.com/domains/${encodeURIComponent(domain_name)}/rules/routes/bulk`;
      const putResponse = await fetch(putUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': 'text/csv',
          'Authorization': COALIAS_API_KEY
        },
        body: csvContent
      });

      const responseText = await putResponse.text();
      
      if (!putResponse.ok) {
        throw new Error(`Failed to bulk update system routes for batch ${i + 1} (${putResponse.status}): ${responseText}`);
      }

      try {
        migrationResults.push(JSON.parse(responseText));
      } catch (parseError) {
        migrationResults.push({ message: responseText });
      }
    }

    res.status(200).json({
      ok: true,
      message: `Successfully shifted ${systemRoutes.length} system route(s) to "${route}" across ${batches.length} batch(es).`,
      details: migrationResults
    });

  } catch (error) {
    console.error('[Coalias System Update Error]:', error);
    res.status(500).json({ error: error.message });
  }
});


///////////////////////////////////////////////////
///////////        HOLIDAYS API       /////////////
///////////////////////////////////////////////////

const Holidays = require('date-holidays');

/**
 * Endpoint to list all supported countries and guess a default ISO based on the user's timezone.
 * URL: GET /api/countries?user_timezone=Asia/Karachi
 */
app.get('/api/countries', (req, res) => {
  const { lang, user_timezone } = req.query;
  
  try {
    const hd = new Holidays();
    const countriesMap = hd.getCountries(lang || 'en');
    
    // 1. Transform the map into a structured list
    const countriesList = Object.entries(countriesMap).map(([iso, name]) => {
      let states = null;
      try {
        const hdCountry = new Holidays(iso);
        states = hdCountry.getStates(iso);
      } catch (e) {
        // Suppress errors for regions without state data
      }

      return {
        name,
        iso,
        states: states ? Object.entries(states).map(([stateCode, stateName]) => ({
          code: stateCode,
          name: stateName
        })) : []
      };
    });

    // 2. Guess Default Country ISO from user_timezone parameter
    let defaultCountryIso = 'US'; // Fallback default
    
    if (user_timezone) {
      const tzMap = {
        // North America
        'America/New_York': 'US', 'America/Chicago': 'US', 'America/Denver': 'US', 'America/Los_Angeles': 'US',
        'America/Phoenix': 'US', 'America/Anchorage': 'US', 'America/Honolulu': 'US',
        'America/Toronto': 'CA', 'America/Vancouver': 'CA', 'America/Winnipeg': 'CA',
        'America/Mexico_City': 'MX',
        
        // South Asia / Central Asia
        'Asia/Karachi': 'PK', 'Asia/Kolkata': 'IN', 'Asia/Calcutta': 'IN', 'Asia/Dhaka': 'BD', 
        'Asia/Colombo': 'LK', 'Asia/Kathmandu': 'NP', 'Asia/Kabul': 'AF', 'Asia/Tashkent': 'UZ',
        
        // Middle East
        'Asia/Dubai': 'AE', 'Asia/Riyadh': 'SA', 'Asia/Baghdad': 'IQ', 'Asia/Tehran': 'IR',
        'Asia/Jerusalem': 'IL', 'Asia/Beirut': 'LB', 'Asia/Amman': 'JO',
        
        // Europe
        'Europe/London': 'GB', 'Europe/Dublin': 'IE', 'Europe/Paris': 'FR', 'Europe/Berlin': 'DE',
        'Europe/Rome': 'IT', 'Europe/Madrid': 'ES', 'Europe/Amsterdam': 'NL', 'Europe/Brussels': 'BE',
        'Europe/Vienna': 'AT', 'Europe/Zurich': 'CH', 'Europe/Stockholm': 'SE', 'Europe/Oslo': 'NO',
        'Europe/Copenhagen': 'DK', 'Europe/Helsinki': 'FI', 'Europe/Athens': 'GR', 'Europe/Istanbul': 'TR',
        'Europe/Kiev': 'UA', 'Europe/Moscow': 'RU',
        
        // East Asia / Southeast Asia
        'Asia/Tokyo': 'JP', 'Asia/Seoul': 'KR', 'Asia/Shanghai': 'CN', 'Asia/Hong_Kong': 'HK',
        'Asia/Singapore': 'SG', 'Asia/Bangkok': 'TH', 'Asia/Jakarta': 'ID', 'Asia/Manila': 'PH',
        'Asia/Kuala_Lumpur': 'MY', 'Asia/Taipei': 'TW', 'Asia/Ho_Chi_Minh': 'VN',
        
        // Oceania
        'Australia/Sydney': 'AU', 'Australia/Melbourne': 'AU', 'Australia/Brisbane': 'AU', 
        'Australia/Perth': 'AU', 'Pacific/Auckland': 'NZ',
        
        // Africa / South America
        'Africa/Johannesburg': 'ZA', 'Africa/Cairo': 'EG', 'Africa/Lagos': 'NG', 'Africa/Nairobi': 'KE',
        'America/Sao_Paulo': 'BR', 'America/Argentina/Buenos_Aires': 'AR', 'America/Santiago': 'CL', 'America/Bogota': 'CO'
      };

      // Exact Match
      if (tzMap[user_timezone]) {
        defaultCountryIso = tzMap[user_timezone];
      } else {
        // Fallback: Try a prefix match on the zone identifier prefix (e.g. "Australia/" -> "AU")
        const normalizedTz = user_timezone.toLowerCase();
        if (normalizedTz.includes('australia')) defaultCountryIso = 'AU';
        else if (normalizedTz.includes('argentina')) defaultCountryIso = 'AR';
        else if (normalizedTz.includes('canada')) defaultCountryIso = 'CA';
        else if (normalizedTz.includes('india')) defaultCountryIso = 'IN';
        else if (normalizedTz.includes('london')) defaultCountryIso = 'GB';
      }
    }

    res.status(200).json({
      ok: true,
      default_country_iso: defaultCountryIso,
      count: countriesList.length,
      countries: countriesList
    });
  } catch (error) {
    console.error('Error fetching countries list:', error);
    res.status(500).json({ error: error.message });
  }
});

/**
 * Endpoint to fetch next upcoming holiday occurrences, sorted chronologically,
 * with standard Timestamps compatible with Bubble.io Date fields.
 * URL: GET /api/holidays?country=US&current_day=2026-08-12&user_timezone=Asia/Karachi
 */
app.get('/api/holidays', (req, res) => {
  const { country, current_day, user_timezone } = req.query;

  if (!country) {
    return res.status(400).json({ error: 'The "country" query parameter is required (e.g., US).' });
  }

  // Fallback to the current system date if current_day is not provided
  const baseDateString = current_day || new Date().toISOString().split('T')[0];
  const baseDate = new Date(baseDateString);
  const currentYear = baseDate.getFullYear();
  const tz = user_timezone || 'UTC';

  try {
    const hd = new Holidays(country.toUpperCase());
    
    // 1. Retrieve holidays for both the current year and the next year
    const holidaysThisYear = hd.getHolidays(currentYear) || [];
    const holidaysNextYear = hd.getHolidays(currentYear + 1) || [];

    // 2. Map holidays by name to track occurrences
    const holidayMap = new Map();

    holidaysThisYear.forEach(h => {
      holidayMap.set(h.name, {
        name: h.name,
        thisYear: h,
        nextYear: null
      });
    });

    holidaysNextYear.forEach(h => {
      if (holidayMap.has(h.name)) {
        holidayMap.get(h.name).nextYear = h;
      } else {
        holidayMap.set(h.name, {
          name: h.name,
          thisYear: null,
          nextYear: h
        });
      }
    });

    const upcomingHolidays = [];
    
    // Normalize current day to midnight for clean comparison
    const baseMidnight = new Date(baseDate.getFullYear(), baseDate.getMonth(), baseDate.getDate()).getTime();

    // 3. Determine if we should use this year's occurrence or next year's occurrence
    for (const [name, occurrences] of holidayMap.entries()) {
      let targetHoliday = null;

      if (occurrences.thisYear) {
        const holidayDate = new Date(occurrences.thisYear.start);
        const holidayMidnight = new Date(holidayDate.getFullYear(), holidayDate.getMonth(), holidayDate.getDate()).getTime();

        // If the holiday is today or in the future
        if (holidayMidnight >= baseMidnight) {
          targetHoliday = occurrences.thisYear;
        }
      }

      // If it has already passed this year, use next year's date
      if (!targetHoliday && occurrences.nextYear) {
        targetHoliday = occurrences.nextYear;
      }

      if (targetHoliday) {
        upcomingHolidays.push({
          name: name,
          raw_date: targetHoliday.start, // Date object or ISO string from package
          type: targetHoliday.type
        });
      }
    }

    // 4. Sort chronologically by the determined next occurrence date
    upcomingHolidays.sort((a, b) => new Date(a.raw_date) - new Date(b.raw_date));

    // 5. Format dates for UI display ("Next: MMM D, YYYY") and Bubble-friendly formats
    const formatter = new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      timeZone: tz
    });

    const finalHolidaysList = upcomingHolidays.map(h => {
      const dateObj = new Date(h.raw_date);
      const formattedDate = formatter.format(dateObj);
      
      return {
        name: h.name,
        next_occurrence: `Next: ${formattedDate}`,
        // Bubble-friendly parameters:
        timestamp_ms: dateObj.getTime(),               // Numerical timestamp (e.g. 1788757200000)
        iso_date: dateObj.toISOString(),               // ISO 8601 String (e.g. "2026-09-07T00:00:00.000Z")
        type: h.type
      };
    });

    res.status(200).json({
      ok: true,
      country: country.toUpperCase(),
      current_day: baseDateString,
      user_timezone: tz,
      count: finalHolidaysList.length,
      holidays: finalHolidaysList
    });

  } catch (error) {
    console.error(`Error calculating upcoming holidays for ${country}:`, error);
    res.status(500).json({ error: error.message });
  }
});


///////////////////////////////////////////////////
///////////      GoHighLevel CRM      /////////////
///////////////////////////////////////////////////

/**
 * Helper: Fetches secure GHL access credentials from the Bubble workflow database.
 * Returns both the 'accessToken' (PIT) and optional 'locationId'.
 */
async function getGHLCredentials(memberUniqueId, version) {
    const versionPath = version ? `/${version}` : '';
    const bubbleUrl = `https://upward.page${versionPath}/api/1.1/wf/get_ghl_credentials`;

    console.log(`[GHL Export] Fetching secure tokens for member: ${memberUniqueId}`);
    
    try {
        const response = await fetch(bubbleUrl, {
            method: 'POST',
            headers: { 
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${process.env.BUBBLE_AUTH_SECRET}`
            },
            body: JSON.stringify({ member: memberUniqueId })
        });

        if (!response.ok) {
            throw new Error(`Failed to contact Bubble credential endpoint. Status: ${response.status}`);
        }

        const data = await response.json();
        
        const accessToken = data.response?.access_token || data.access_token;
        const locationId = data.response?.location_id || data.location_id;

        if (!accessToken) {
            throw new Error('Access Token (PIT) is completely missing from Bubble credentials.');
        }

        return { accessToken, locationId };
    } catch (error) {
        console.error(`[GHL Export Error] Bubble credential lookup failed:`, error.message);
        throw error;
    }
}

/**
 * Helper Fallback: Attempts to dynamically search for the Location ID of the Sub-Account 
 * if not returned by Bubble. (Requires locations.readonly scope to succeed).
 */
async function discoverLocationId(accessToken) {
    try {
        const res = await fetch('https://services.leadconnectorhq.com/locations/search', {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${accessToken}`,
                'Version': '2021-04-15'
            }
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (data.locations && data.locations.length > 0) {
            return data.locations[0].id;
        }
    } catch (err) {
        console.warn('[GHL Export Warn] Location dynamic search failed (normal behavior for restricted Sub-Account PITs without Agency access):', err.message);
    }
    return null;
}

/**
 * Helper: Converts full country names to standard ISO 3166-1 alpha-2 codes.
 * Returns null if no match is found.
 */
function convertToISO2Country(countryName) {
    if (!countryName) return null;
    const cleanName = countryName.toLowerCase().trim();
    
    const countryMap = {
        'united states': 'US', 'usa': 'US', 'united states of america': 'US',
        'canada': 'CA',
        'united kingdom': 'GB', 'uk': 'GB', 'britain': 'GB', 'england': 'GB',
        'australia': 'AU',
        'germany': 'DE', 'deutschland': 'DE',
        'france': 'FR',
        'india': 'IN',
        'netherlands': 'NL',
        'new zealand': 'NZ',
        'mexico': 'MX',
        'spain': 'ES',
        'italy': 'IT',
        'brazil': 'BR',
        'south africa': 'ZA',
        'sweden': 'SE',
        'switzerland': 'CH'
    };

    if (cleanName.length === 2) {
        return cleanName.toUpperCase();
    }
    
    return countryMap[cleanName] || null;
}

/**
 * API Route: Receives contacts and exports/upserts them to the connected GoHighLevel account.
 * Handles dynamic standard vs. custom field routing, missing custom field auto-creation,
 * and passes the correct GoHighLevel V2 "fieldValue" formats.
 */
app.post('/api/ghl/export-contacts', async (req, res) => {
    try {
        const { contacts, member_unique_id, version } = req.body;

        if (!contacts || !Array.isArray(contacts)) {
            return res.status(400).json({ error: 'Contacts array is required.' });
        }
        if (!member_unique_id) {
            return res.status(400).json({ error: 'Member Unique ID (member_unique_id) is required.' });
        }

        // 1. Fetch credentials
        const { accessToken, locationId } = await getGHLCredentials(member_unique_id, version);
        
        let activeLocationId = locationId;
        if (!activeLocationId) {
            console.warn(`[GHL Export Warn] Location ID missing from Bubble response. Initiating dynamic lookup fallback...`);
            activeLocationId = await discoverLocationId(accessToken);
        }

        if (!activeLocationId) {
            return res.status(400).json({
                error: 'Location ID is required but missing. GoHighLevel requires a valid Location ID to be returned alongside your PIT token.'
            });
        }

        console.log(`[GHL Export] Querying existing custom fields for Location: ${activeLocationId}`);

        // 2. Fetch existing custom fields to build a name -> ID map
        const ghlFieldsRes = await fetch(`https://services.leadconnectorhq.com/locations/${activeLocationId}/customFields`, {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${accessToken}`,
                'Version': '2021-04-15'
            }
        });

        if (!ghlFieldsRes.ok) {
            const errorText = await ghlFieldsRes.text();
            throw new Error(`Failed to fetch GHL custom fields: ${ghlFieldsRes.status} - ${errorText}`);
        }

        const ghlFieldsData = await ghlFieldsRes.json();
        const customFieldsMap = {};
        
        if (ghlFieldsData.customFields) {
            ghlFieldsData.customFields.forEach(field => {
                customFieldsMap[field.name.toLowerCase().trim()] = field.id;
            });
        }

        // Expanded list of standard GHL fields to prevent custom field auto-creation collision
        const standardFields = [
            'first name', 'last name', 'name', 'email', 'phone', 'phone number',
            'company name', 'companyname', 'company', 'organization', 'website', 
            'address1', 'address', 'city', 'state', 'state/province', 'postal code', 
            'postalcode', 'zip', 'zip/postal code', 'country', 'facebook'
        ];

        // 3. Scan contacts for non-standard fields that need to be auto-created in GHL
        const uniqueFieldNamesToCreate = new Set();
        contacts.forEach(contact => {
            Object.keys(contact).forEach(key => {
                const lowerKey = key.toLowerCase().trim();
                if (!standardFields.includes(lowerKey) && !customFieldsMap[lowerKey]) {
                    uniqueFieldNamesToCreate.add(key.trim());
                }
            });
        });

        // 4. Auto-create any missing custom fields in GHL
        for (const fieldName of uniqueFieldNamesToCreate) {
            const lowerFieldName = fieldName.toLowerCase().trim();
            console.log(`[GHL Auto-Schema] Creating missing custom field in GHL: "${fieldName}"`);
            
            try {
                const createFieldRes = await fetch(`https://services.leadconnectorhq.com/locations/${activeLocationId}/customFields`, {
                    method: 'POST',
                    headers: {
                        'Authorization': `Bearer ${accessToken}`,
                        'Version': '2021-04-15',
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        name: fieldName,
                        dataType: 'TEXT',
                        model: 'contact'
                    })
                });

                const createFieldData = await createFieldRes.json();

                if (createFieldRes.ok && createFieldData.customField) {
                    customFieldsMap[lowerFieldName] = createFieldData.customField.id;
                    console.log(`[GHL Auto-Schema] Successfully created field "${fieldName}" with ID: ${createFieldData.customField.id}`);
                } else {
                    console.error(`[GHL Auto-Schema Failed] Could not create field "${fieldName}":`, JSON.stringify(createFieldData));
                }
            } catch (err) {
                console.error(`[GHL Auto-Schema Error] Exception creating field "${fieldName}":`, err.message);
            }
        }

        // 5. Send contacts loop (Using /contacts/upsert instead of /contacts/)
        console.log(`[GHL Export] Initiating upload loop for ${contacts.length} contacts using upsert...`);
        const results = { success: 0, failed: 0, details: [] };

        for (const contact of contacts) {
            const contactPayload = {
                locationId: activeLocationId,
                customFields: []
            };

            const originalDisplayName = contact.Email || contact['Phone Number'] || contact.Name || 'Unknown';

            // Dynamic key mapping
            Object.keys(contact).forEach(key => {
                const val = contact[key];
                if (val === undefined || val === null || val === '') return;

                const lowerKey = key.toLowerCase().trim();

                switch (lowerKey) {
                    case 'first name':
                    case 'firstname':
                        contactPayload.firstName = String(val);
                        break;
                    case 'last name':
                    case 'lastname':
                        contactPayload.lastName = String(val);
                        break;
                    case 'name':
                    case 'contact name':
                    case 'lead name':
                        contactPayload.name = String(val);
                        break;
                    case 'email': {
                        const rawEmailString = String(val).trim();
                        if (rawEmailString.includes('|')) {
                            // Extract the first address as the primary email for GHL root validation
                            const emailList = rawEmailString.split('|').map(e => e.trim());
                            contactPayload.email = emailList[0].toLowerCase();
                            
                            // Map all emails as an additional custom field so data remains preserved in the dashboard
                            const fallbackEmailFieldId = customFieldsMap['all_emails'] || customFieldsMap['emails'] || customFieldsMap['email'];
                            if (fallbackEmailFieldId) {
                                contactPayload.customFields.push({
                                    id: fallbackEmailFieldId,
                                    fieldValue: rawEmailString
                                });
                            }
                        } else {
                            contactPayload.email = rawEmailString.toLowerCase();
                        }
                        break;
                    }
                    case 'phone':
                    case 'phone number': {
                        const rawPhoneString = String(val).trim();
                        if (rawPhoneString.includes('|')) {
                            // Extract the first number as primary phone to ensure GHL root compliance
                            const phoneList = rawPhoneString.split('|').map(p => p.trim());
                            contactPayload.phone = phoneList[0];
                            
                            // Map all numbers as an additional custom field so data remains preserved in the dashboard
                            const fallbackPhoneFieldId = customFieldsMap['all_phones'] || customFieldsMap['additional phones'];
                            if (fallbackPhoneFieldId) {
                                contactPayload.customFields.push({
                                    id: fallbackPhoneFieldId,
                                    fieldValue: rawPhoneString
                                });
                            }
                        } else {
                            contactPayload.phone = rawPhoneString;
                        }
                        break;
                    }
                    case 'company name':
                    case 'companyname':
                    case 'company':
                    case 'organization':
                        contactPayload.companyName = String(val);
                        break;
                    case 'website':
                        contactPayload.website = String(val);
                        break;
                    case 'address1':
                    case 'address':
                        contactPayload.address1 = String(val);
                        break;
                    case 'city':
                        contactPayload.city = String(val);
                        break;
                    case 'state':
                    case 'state/province':
                        contactPayload.state = String(val);
                        break;
                    case 'postal code':
                    case 'postalcode':
                    case 'zip':
                    case 'zip/postal code':
                        contactPayload.postalCode = String(val);
                        break;
                    case 'facebook':
                        contactPayload.facebook = String(val);
                        break;
                    case 'country': {
                        const countryCode = convertToISO2Country(String(val));
                        if (countryCode) {
                            contactPayload.country = countryCode;
                        } else {
                            const customCountryId = customFieldsMap['country'] || customFieldsMap['country name'];
                            if (customCountryId) {
                                contactPayload.customFields.push({
                                    id: customCountryId,
                                    fieldValue: String(val)
                                });
                            }
                        }
                        break;
                    }
                    default:
                        const ghlFieldId = customFieldsMap[lowerKey];
                        if (ghlFieldId) {
                            contactPayload.customFields.push({
                                id: ghlFieldId,
                                fieldValue: String(val)
                            });
                        }
                        break;
                }
            });

            // Skip contacts with zero identifier data
            if (!contactPayload.email && !contactPayload.phone && !contactPayload.name) {
                results.details.push({ contact: originalDisplayName, status: 'skipped', reason: 'Missing name, email, and phone number' });
                continue;
            }

            try {
                // Changed from POST /contacts/ to POST /contacts/upsert
                const contactRes = await fetch('https://services.leadconnectorhq.com/contacts/upsert', {
                    method: 'POST',
                    headers: {
                        'Authorization': `Bearer ${accessToken}`,
                        'Version': '2021-04-15',
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(contactPayload)
                });

                const contactData = await contactRes.json();

                if (contactRes.ok) {
                    results.success++;
                    results.details.push({ contact: originalDisplayName, status: 'success' });
                } else {
                    results.failed++;
                    
                    // Parse the specific reason for failure
                    let failReason = contactData.message || 'Unknown GHL rejection';
                    if (Array.isArray(failReason)) failReason = failReason.join(', ');
                    
                    results.details.push({ contact: originalDisplayName, status: 'failed', error: failReason });
                    console.error('[GHL Export] Failed to upsert contact:', JSON.stringify(contactData));
                }
            } catch (err) {
                results.failed++;
                results.details.push({ contact: originalDisplayName, status: 'error', error: err.message });
                console.error('[GHL Export] Request failure during contact post:', err.message);
            }
        }

        return res.status(200).json({
            message: 'Sync process completed',
            processed_count: contacts.length,
            success_count: results.success,
            failed_count: results.failed,
            details: results.details
        });

    } catch (err) {
        console.error('[GHL Export Process Error]:', err.stack || err.message);
        return res.status(500).json({ error: err.message });
    }
});


///////////////////////////////////////////////////
///////////    Google Mailbox (Gmail)   ///////////
///////////////////////////////////////////////////

// ==== CONFIGURATION ====
const CONFIG_GOOGLE_MAILBOX = {
  // These serve as defaults when no member-specific keys exist
  DEFAULT_CLIENT_ID: process.env.GOOGLE_MAILBOX_CLIENT_ID || process.env.GOOGLE_CALENDAR_CLIENT_ID,
  DEFAULT_CLIENT_SECRET: process.env.GOOGLE_MAILBOX_CLIENT_SECRET || process.env.GOOGLE_CALENDAR_CLIENT_SECRET,
  DEFAULT_DOMAIN: process.env.COMPANION_DOMAIN,
  JWT_SECRET: process.env.COMPANION_SECRET,
  TOKEN_EXPIRY: '5m',
  COOKIE_NAME: 'google_mailbox_auth_state',
  // Scopes required to view, modify, send, and manage their mailbox
  SCOPES: [
    'https://www.googleapis.com/auth/gmail.readonly',
    'https://www.googleapis.com/auth/gmail.send',
    'https://www.googleapis.com/auth/gmail.modify',
    'https://www.googleapis.com/auth/userinfo.email',
    'https://www.googleapis.com/auth/userinfo.profile'
  ]
};

// Helper: Get Dynamic Google Mailbox Credentials & Domain
async function getGoogleMailboxCredentials(memberUniqueId) {
  let credentials = {
    clientId: CONFIG_GOOGLE_MAILBOX.DEFAULT_CLIENT_ID,
    clientSecret: CONFIG_GOOGLE_MAILBOX.DEFAULT_CLIENT_SECRET,
    // Default redirect URI
    redirectUri: `https://${CONFIG_GOOGLE_MAILBOX.DEFAULT_DOMAIN}/login/google/mailbox/callback`
  };

  if (!memberUniqueId) return credentials;

  // try {
  //   // Queries your Bubble workflow API for user-specific custom credentials
  //   const response = await fetch("https://upward.page/api/1.1/wf/get_google_mailbox_credentials", {
  //     method: "POST",
  //     headers: { "Content-Type": "application/json" },
  //     body: JSON.stringify({ member: memberUniqueId })
  //   });

  //   if (response.ok) {
  //     const json = await response.json();
  //     const data = json.response || json;

  //     const isPrivateLabelled = data.private_labelled === true || data.private_labelled === "true";

  //     if (isPrivateLabelled) {
  //       if (data.client_id && data.client_secret) {
  //         credentials.clientId = data.client_id;
  //         credentials.clientSecret = data.client_secret;
  //       }

  //       if (data.companion_domain) {
  //          let cleanDomain = data.companion_domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  //          credentials.redirectUri = `https://${cleanDomain}/login/google/mailbox/callback`;
  //       }
  //     }
  //   }
  // } catch (error) {
  //   console.error(`[Google Mailbox Auth] API check failed for ${memberUniqueId}:`, error.message);
  // }

  return credentials;
}

// ==== STATE UTILS ====
function generateMailboxStateToken(origin, memberUniqueId) {
  return jwt.sign({ origin, memberUniqueId }, CONFIG_GOOGLE_MAILBOX.JWT_SECRET, { expiresIn: CONFIG_GOOGLE_MAILBOX.TOKEN_EXPIRY });
}

function verifyMailboxStateToken(token) {
  try {
    // Decodes { origin, memberUniqueId }
    return jwt.verify(token, CONFIG_GOOGLE_MAILBOX.JWT_SECRET);
  } catch (err) {
    return null;
  }
}

// ==== LOGIN ENDPOINT ====
app.get('/login/google/mailbox', async (req, res) => {
  const { origin, member_unique_id } = req.query;
  if (!origin) return res.status(400).json({ error: 'Origin parameter is required' });

  // 1. Fetch Dynamic Credentials and URI configuration
  const creds = await getGoogleMailboxCredentials(member_unique_id);

  // 2. CHECK DOMAIN MATCH (Pre-flight Redirect)
  try {
    const targetUrlObj = new URL(creds.redirectUri);
    const targetHost = targetUrlObj.host; 
    const currentHost = req.get('host');  

    if (targetHost && currentHost && targetHost !== currentHost) {
      const newStartUrl = `https://${targetHost}/login/google/mailbox?origin=${encodeURIComponent(origin)}&member_unique_id=${encodeURIComponent(member_unique_id)}`;
      return res.redirect(newStartUrl);
    }
  } catch (e) {
    console.error("Error checking domain match", e);
  }

  // 3. Generate CSRF State & Set Cookie
  const stateToken = generateMailboxStateToken(origin, member_unique_id);
  res.cookie(CONFIG_GOOGLE_MAILBOX.COOKIE_NAME, stateToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 5 * 60 * 1000 // 5 minutes
  });

  // 4. Create Dynamic OAuth Client
  const dynamicOauth2Client = new google.auth.OAuth2(
    creds.clientId,
    creds.clientSecret,
    creds.redirectUri
  );

  const url = dynamicOauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: false,
    scope: CONFIG_GOOGLE_MAILBOX.SCOPES,
    state: stateToken
  });
  res.redirect(url);
});

// ==== CALLBACK ENDPOINT ====
app.get('/login/google/mailbox/callback', async (req, res) => {
  const { code } = req.query;
  const stateToken = req.cookies[CONFIG_GOOGLE_MAILBOX.COOKIE_NAME];
  
  const decodedState = verifyMailboxStateToken(stateToken);
  res.clearCookie(CONFIG_GOOGLE_MAILBOX.COOKIE_NAME);

  if (!decodedState || !decodedState.origin) {
    return res.status(400).send(`
      <html><body>
      <h3>Missing or invalid state token</h3>
      <p>This usually happens if your browser blocks third-party cookies, or if the domain changed during login.</p>
      </body></html>
    `);
  }

  const origin = decodedState.origin;
  const memberUniqueId = decodedState.memberUniqueId;

  try {
    const problem = signInProblem(req.query);
    if (problem) throw new Error(problem);

    // 1. Re-fetch Dynamic Credentials
    const creds = await getGoogleMailboxCredentials(memberUniqueId);

    // 2. Create Dynamic Client
    const dynamicOauth2Client = new google.auth.OAuth2(
      creds.clientId,
      creds.clientSecret,
      creds.redirectUri
    );

    const { tokens } = await dynamicOauth2Client.getToken(code);

    const refresh_token = tokens.refresh_token || null;
    const access_token = tokens.access_token || null;
    const expires_in = tokens.expiry_date
      ? Math.floor((tokens.expiry_date - Date.now()) / 1000)
      : null;

    const infoForJwt = {
      refresh_token,
      access_token,
      expires_in
    };

    // Encrypt authentication tokens inside a short-lived temporary JWT
    const loginToken = jwt.sign(infoForJwt, CONFIG_GOOGLE_MAILBOX.JWT_SECRET, { expiresIn: '2m' });

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Mailbox Authentication</title>
        <script>
          (function() {
            const token = '${loginToken}';
            const targetOrigin = '${origin}';
            const source = 'companion-google-mailbox';

            if (window.opener && !window.opener.closed) {
              window.opener.postMessage({
                source: source,
                loginToken: token,
                status: 'success'
              }, targetOrigin);

              localStorage.setItem('googleMailboxRefreshToken', token);
              localStorage.setItem('googleMailboxAuthOrigin', targetOrigin);

              setTimeout(() => window.close(), 100);
            } else {
              document.getElementById('auto-close').style.display = 'none';
              document.getElementById('manual-close').style.display = 'block';
            }
          })();
        </script>
        <style>
          body { font-family: Arial, sans-serif; text-align: center; padding: 40px; }
          #manual-close { display: none; margin-top: 20px; }
          button { padding: 10px 20px; background: #4285F4; color: white; border: none; border-radius: 4px; cursor: pointer; }
        </style>
      </head>
      <body>
        <p id="auto-close">Authentication complete. Closing window...</p>
        <div id="manual-close">
          <p>Authentication complete. You may now close this window.</p>
          <button onclick="window.close()">Close Window</button>
        </div>
      </body>
      </html>
    `);
  } catch (error) {
    const safeMsg = ("" + error.message).replace(/'/g, "\\'");
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Google Mailbox Error</title>
        <script>
          window.opener && window.opener.postMessage({
            source: 'companion-google-mailbox',
            status: 'error',
            error: '${safeMsg}'
          }, '${origin}');
          window.close();
        </script>
      </head>
      <body>
        <p>Authentication failed. Closing window...</p>
      </body>
      </html>
    `);
  }
});

// ==== TOKEN INFO VERIFICATION ENDPOINT ====
app.get('/login/tokeninfo/mailbox', (req, res) => {
  const { token } = req.query;
  if (!token) return res.status(400).json({ failed: true, error: 'Token is required' });

  try {
    const decoded = jwt.verify(token, CONFIG_GOOGLE_MAILBOX.JWT_SECRET);
    if (!decoded.refresh_token) {
      return res.status(401).json({ failed: true, error: 'No refresh_token present. Did user consent?' });
    }
    res.json({
      refresh_token: decoded.refresh_token,
      access_token: decoded.access_token,
      expires_in: decoded.expires_in,
      failed: false
    });
  } catch (err) {
    res.status(401).json({ failed: true, error: 'Invalid or expired token' });
  }
});



///////////////////////////////////////////////////////////////
///////////   Outlook Mailbox & Calendar (Microsoft)  ////////
/////////////////////////////////////////////////////////////

const sharedSecret = process.env.COMPANION_SECRET;
const serviceHost = process.env.COMPANION_DOMAIN;
const cookieOptions = { httpOnly: true, secure: true, sameSite: 'lax', path: '/' };

const CALENDAR_SCOPES = ['openid', 'profile', 'email', 'offline_access', 'User.Read', 'Calendars.ReadWrite'];
const MAILBOX_SCOPES = ['openid', 'profile', 'email', 'offline_access', 'User.Read', 'Mail.ReadWrite', 'Mail.Send'];

function exactOrigin(input) {
  if (typeof input !== 'string') throw new Error('invalid_origin');
  const url = new URL(input);
  if (url.protocol !== 'https:' || url.origin !== input) throw new Error('invalid_origin');
  return url.origin;
}

function serviceOrigin() {
  if (!serviceHost) throw new Error('missing_configuration');
  return exactOrigin(serviceHost.startsWith('https://') ? serviceHost : `https://${serviceHost}`);
}

function key() {
  if (!sharedSecret) throw new Error('missing_configuration');
  return crypto.createHash('sha256').update('upward-outlook-handoff-v1\0').update(sharedSecret).digest();
}

function seal(payload, purpose) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  cipher.setAAD(Buffer.from(purpose));
  const body = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  return jwt.sign({ purpose, outlook_encrypted: Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64') }, sharedSecret, { algorithm: 'HS256', expiresIn: '2m' });
}

function unseal(token, purpose, allowLegacyGoogle = false) {
  const decoded = jwt.verify(token, sharedSecret, { algorithms: ['HS256'] });
  if (!decoded.outlook_encrypted) {
    if (allowLegacyGoogle) return decoded;
    throw new Error('invalid_handoff');
  }
  if (decoded.purpose !== purpose) throw new Error('invalid_handoff');
  const bytes = Buffer.from(decoded.outlook_encrypted, 'base64');
  if (bytes.length < 29) throw new Error('invalid_handoff');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), bytes.subarray(0, 12));
  decipher.setAAD(Buffer.from(purpose));
  decipher.setAuthTag(bytes.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8'));
}

const inlineJson = (value) => JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

function popup(res, origin, source, payload) {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' });
  return res.type('html').send(`<!doctype html><html><head><meta charset="utf-8"><title>Outlook connection</title></head><body><p>${payload.status === 'success' ? 'Connection complete. You may close this window.' : 'Connection could not finish. Please return to Upward and reconnect.'}</p><script>
    const result = ${inlineJson({ source, ...payload })};
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage(result, ${inlineJson(origin)});
      setTimeout(() => window.close(), 150);
    }
  </script></body></html>`);
}

function safeError(error) {
  const code = String(error?.message || 'connection_failed');
  return /^[a-zA-Z0-9_]+$/.test(code) && code.length < 80 ? code : 'connection_failed';
}

// Curated, credential-free guidance for the failures an owner can actually act on.
const CONNECTION_HINTS = {
  access_denied: 'Sign-in was cancelled.',
  offline_access_permission_missing: 'Microsoft did not grant "Offline access" (offline_access), so no refresh token was issued. In the Entra app registration: API permissions -> Add a permission -> Microsoft Graph -> Delegated -> Offline access -> offline_access -> Add permissions, then reconnect the mailbox.',
  offline_access_not_granted: 'Microsoft withheld the refresh token even after full consent. Reconnect the mailbox and approve every requested permission, or try a different mailbox account.',
  required_scope_not_granted: 'Microsoft did not grant every permission Upward requested. Reconnect and approve all requested permissions.',
};

function grantedScopes(token) {
  return new Set(String(token.scope || '').split(/\s+/).map(s => s.replace(/^https:\/\/graph\.microsoft\.com\//i, '').toLowerCase()));
}

// A refresh_token only arrives when the grant keeps offline_access, and Microsoft only
// offers that permission when the Entra app registration declares it. Name the missing
// piece instead of asking the builder to guess about consent.
function missingRefreshError(token) {
  // Permission names, never tokens: the builder needs to see exactly what
  // Microsoft's grant contained to tell a stale consent from a missing permission.
  const granted = [...grantedScopes(token)];
  const error = new Error(granted.includes('offline_access') ? 'offline_access_not_granted' : 'offline_access_permission_missing');
  error.grantedScopes = granted;
  return error;
}

function outlookConnectionFailed(res, origin, source, code, granted) {
  const base = CONNECTION_HINTS[code] || `Microsoft connection failed (${code}). Please reconnect.`;
  const hint = Array.isArray(granted) && granted.length ? `${base} Microsoft granted: ${granted.join(', ')}.` : base;
  if (origin) return popup(res, origin, source, { status: 'error', code, error: hint });
  return res.status(400).json({ failed: true, error: code, hint });
}

app.get('/login/outlook/calendar', (req, res) => {
  try {
    const origin = exactOrigin(req.query.origin);
    const clientId = process.env.OUTLOOK_CALENDAR_CLIENT_ID;
    const clientSecret = process.env.OUTLOOK_CALENDAR_CLIENT_SECRET;
    if (!sharedSecret || !clientId || !clientSecret) throw new Error('missing_configuration');
    const redirect = serviceOrigin() + '/login/outlook/callback';
    const state = crypto.randomBytes(32).toString('base64url');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const cookie = jwt.sign({ purpose: 'calendar', state, origin, verifier }, sharedSecret, { algorithm: 'HS256', expiresIn: '5m' });
    res.cookie('outlook_auth_state', cookie, { ...cookieOptions, maxAge: 300000 });
    const query = new URLSearchParams({ client_id: clientId, response_type: 'code', response_mode: 'query',
      redirect_uri: redirect, scope: CALENDAR_SCOPES.join(' '), state, prompt: 'consent',
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' });
    res.set('Cache-Control', 'no-store');
    return res.redirect(`https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${query}`);
  } catch (error) {
    return res.status(400).json({ failed: true, error: safeError(error) });
  }
});

app.get('/login/outlook/mailbox', (req, res) => {
  try {
    const origin = exactOrigin(req.query.origin);
    // Never mix a mailbox client ID with another client's secret.
    const clientId = process.env.MS_MAILBOX_CLIENT_ID || process.env.OUTLOOK_CALENDAR_CLIENT_ID;
    const clientSecret = process.env.MS_MAILBOX_CLIENT_ID ? process.env.MS_MAILBOX_CLIENT_SECRET : process.env.OUTLOOK_CALENDAR_CLIENT_SECRET;
    if (!sharedSecret || !clientId || !clientSecret) throw new Error('missing_configuration');
    const redirect = serviceOrigin() + '/login/outlook/mailbox/callback';
    const state = crypto.randomBytes(32).toString('base64url');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const cookie = jwt.sign({ purpose: 'mailbox', state, origin, verifier }, sharedSecret, { algorithm: 'HS256', expiresIn: '5m' });
    res.cookie('outlook_mailbox_auth_state', cookie, { ...cookieOptions, maxAge: 300000 });
    const query = new URLSearchParams({ client_id: clientId, response_type: 'code', response_mode: 'query',
      redirect_uri: redirect, scope: MAILBOX_SCOPES.join(' '), state,
      // Force a fresh consent evaluation. With select_account Microsoft reuses the
      // cached grant, and a cached grant that predates offline_access comes back
      // without it, so the token endpoint issues an access token and no refresh_token.
      prompt: 'consent',
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' });
    res.set('Cache-Control', 'no-store');
    return res.redirect(`https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${query}`);
  } catch (error) {
    return res.status(400).json({ failed: true, error: safeError(error) });
  }
});

app.get('/login/outlook/callback', async (req, res) => {
  let origin;
  try {
    const cookie = req.cookies?.outlook_auth_state;
    if (typeof cookie !== 'string') throw new Error('invalid_state');
    const state = jwt.verify(cookie, sharedSecret, { algorithms: ['HS256'] });
    if (state.purpose !== 'calendar' || typeof req.query.state !== 'string' || req.query.state !== state.state) throw new Error('invalid_state');
    origin = exactOrigin(state.origin);
    res.clearCookie('outlook_auth_state', cookieOptions);
    if (req.query.error) {
      const code = String(req.query.error);
      throw new Error(/^[a-zA-Z0-9_]+$/.test(code) ? code : 'authorization_failed');
    }
    if (typeof req.query.code !== 'string' || !req.query.code) throw new Error('missing_code');
    const clientId = process.env.OUTLOOK_CALENDAR_CLIENT_ID;
    const clientSecret = process.env.OUTLOOK_CALENDAR_CLIENT_SECRET;
    const response = await fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, signal: AbortSignal.timeout(20000),
      body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret,
        code: req.query.code, code_verifier: state.verifier, grant_type: 'authorization_code',
        redirect_uri: serviceOrigin() + '/login/outlook/callback', scope: CALENDAR_SCOPES.join(' ') }),
    });
    const token = await response.json().catch(() => null);
    if (!response.ok || token?.error || !token?.access_token) {
      // No token response bodies, authorization codes or secrets in logs/errors.
      const code = String(token?.error || `token_http_${response.status}`);
      throw new Error(/^[a-zA-Z0-9_]+$/.test(code) ? code : 'token_failed');
    }
    // Safety net: if the round completes without a refresh_token, run the popup
    // through full consent exactly once with a fresh PKCE pair.
    if (!token.refresh_token && !state.retry) {
      const retryState = crypto.randomBytes(32).toString('base64url');
      const retryVerifier = crypto.randomBytes(32).toString('base64url');
      const retryCookie = jwt.sign({ purpose: 'calendar', state: retryState, origin, verifier: retryVerifier, retry: true }, sharedSecret, { algorithm: 'HS256', expiresIn: '5m' });
      res.cookie('outlook_auth_state', retryCookie, { ...cookieOptions, maxAge: 300000 });
      const retryQuery = new URLSearchParams({ client_id: clientId, response_type: 'code', response_mode: 'query',
        redirect_uri: serviceOrigin() + '/login/outlook/callback', scope: CALENDAR_SCOPES.join(' '), state: retryState, prompt: 'consent',
        code_challenge: crypto.createHash('sha256').update(retryVerifier).digest('base64url'), code_challenge_method: 'S256' });
      res.set('Cache-Control', 'no-store');
      return res.redirect(`https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${retryQuery}`);
    }
    if (!token.refresh_token) throw missingRefreshError(token);
    const granted = grantedScopes(token);
    for (const scope of CALENDAR_SCOPES.filter(s => s.includes('.'))) {
      if (!granted.has(scope.toLowerCase())) throw new Error('required_scope_not_granted');
    }
    const profileResponse = await fetch('https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName', {
      headers: { Authorization: `Bearer ${token.access_token}` }, signal: AbortSignal.timeout(15000),
    });
    if (!profileResponse.ok) throw new Error(`profile_http_${profileResponse.status}`);
    const profile = await profileResponse.json();
    const lifetime = Number(token.expires_in);
    if (!Number.isFinite(lifetime) || lifetime <= 0) throw new Error('invalid_access_expiry');
    const handoff = {
      access_token: token.access_token, refresh_token: token.refresh_token,
      expires_in: lifetime, access_expires_at: Date.now() + lifetime * 1000,
      refresh_token_expires_in: null, // expires_in is ACCESS lifetime, NOT refresh lifetime.
      email: profile.mail || profile.userPrincipalName || null, name: profile.displayName || null, picture: null,
    };
    return popup(res, origin, 'companion-outlook-calendar', { status: 'success', loginToken: seal(handoff, 'calendar') });
  } catch (error) {
    return outlookConnectionFailed(res, origin, 'companion-outlook-calendar', safeError(error), error.grantedScopes);
  }
});

app.get('/login/outlook/mailbox/callback', async (req, res) => {
  let origin;
  try {
    const cookie = req.cookies?.outlook_mailbox_auth_state;
    if (typeof cookie !== 'string') throw new Error('invalid_state');
    const state = jwt.verify(cookie, sharedSecret, { algorithms: ['HS256'] });
    if (state.purpose !== 'mailbox' || typeof req.query.state !== 'string' || req.query.state !== state.state) throw new Error('invalid_state');
    origin = exactOrigin(state.origin);
    res.clearCookie('outlook_mailbox_auth_state', cookieOptions);
    if (req.query.error) {
      const code = String(req.query.error);
      throw new Error(/^[a-zA-Z0-9_]+$/.test(code) ? code : 'authorization_failed');
    }
    if (typeof req.query.code !== 'string' || !req.query.code) throw new Error('missing_code');
    // Never mix a mailbox client ID with another client's secret.
    const clientId = process.env.MS_MAILBOX_CLIENT_ID || process.env.OUTLOOK_CALENDAR_CLIENT_ID;
    const clientSecret = process.env.MS_MAILBOX_CLIENT_ID ? process.env.MS_MAILBOX_CLIENT_SECRET : process.env.OUTLOOK_CALENDAR_CLIENT_SECRET;
    const response = await fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, signal: AbortSignal.timeout(20000),
      body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret,
        code: req.query.code, code_verifier: state.verifier, grant_type: 'authorization_code',
        redirect_uri: serviceOrigin() + '/login/outlook/mailbox/callback', scope: MAILBOX_SCOPES.join(' ') }),
    });
    const token = await response.json().catch(() => null);
    if (!response.ok || token?.error || !token?.access_token) {
      // No token response bodies, authorization codes or secrets in logs/errors.
      const code = String(token?.error || `token_http_${response.status}`);
      throw new Error(/^[a-zA-Z0-9_]+$/.test(code) ? code : 'token_failed');
    }
    // Safety net: if the first round still completes without a refresh_token,
    // run the popup through full consent exactly once with a fresh PKCE pair.
    if (!token.refresh_token && !state.retry) {
      const retryState = crypto.randomBytes(32).toString('base64url');
      const retryVerifier = crypto.randomBytes(32).toString('base64url');
      const retryCookie = jwt.sign({ purpose: 'mailbox', state: retryState, origin, verifier: retryVerifier, retry: true }, sharedSecret, { algorithm: 'HS256', expiresIn: '5m' });
      res.cookie('outlook_mailbox_auth_state', retryCookie, { ...cookieOptions, maxAge: 300000 });
      const retryQuery = new URLSearchParams({ client_id: clientId, response_type: 'code', response_mode: 'query',
        redirect_uri: serviceOrigin() + '/login/outlook/mailbox/callback', scope: MAILBOX_SCOPES.join(' '), state: retryState, prompt: 'consent',
        code_challenge: crypto.createHash('sha256').update(retryVerifier).digest('base64url'), code_challenge_method: 'S256' });
      res.set('Cache-Control', 'no-store');
      return res.redirect(`https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${retryQuery}`);
    }
    if (!token.refresh_token) throw missingRefreshError(token);
    const granted = grantedScopes(token);
    for (const scope of MAILBOX_SCOPES.filter(s => s.includes('.'))) {
      if (!granted.has(scope.toLowerCase())) throw new Error('required_scope_not_granted');
    }
    const profileResponse = await fetch('https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName', {
      headers: { Authorization: `Bearer ${token.access_token}` }, signal: AbortSignal.timeout(15000),
    });
    if (!profileResponse.ok) throw new Error(`profile_http_${profileResponse.status}`);
    const profile = await profileResponse.json();
    const lifetime = Number(token.expires_in);
    if (!Number.isFinite(lifetime) || lifetime <= 0) throw new Error('invalid_access_expiry');
    const handoff = {
      access_token: token.access_token, refresh_token: token.refresh_token,
      expires_in: lifetime, access_expires_at: Date.now() + lifetime * 1000,
      refresh_token_expires_in: null, // expires_in is ACCESS lifetime, NOT refresh lifetime.
      email: profile.mail || profile.userPrincipalName || null, name: profile.displayName || null, picture: null,
    };
    return popup(res, origin, 'companion-outlook-mailbox', { status: 'success', loginToken: seal(handoff, 'mailbox') });
  } catch (error) {
    return outlookConnectionFailed(res, origin, 'companion-outlook-mailbox', safeError(error), error.grantedScopes);
  }
});

app.get('/login/tokeninfo/outlook', (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  if (typeof req.query.token !== 'string') return res.status(400).json({ failed: true, error: 'Token is required' });
  try {
    const info = unseal(req.query.token, 'calendar');
    if (!info.refresh_token || !info.access_token) throw new Error('invalid_handoff');
    const remaining = info.access_expires_at ? Math.max(0, Math.floor((info.access_expires_at - Date.now()) / 1000)) : Number(info.expires_in || 0);
    if (remaining <= 0) throw new Error('expired_handoff');
    return res.json({ failed: false, access_token: info.access_token, refresh_token: info.refresh_token,
      expires_in: remaining, refresh_token_expires_in: null, email: info.email || null,
      name: info.name || null, picture: info.picture || null });
  } catch (_) {
    return res.status(401).json({ failed: true, error: 'Invalid or expired connection token; reconnect.' });
  }
});

app.get('/login/tokeninfo/outlook-mailbox', (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  if (typeof req.query.token !== 'string') return res.status(400).json({ failed: true, error: 'Token is required' });
  try {
    // Outlook-only verifier; Google Mailbox keeps /login/tokeninfo/mailbox.
    const info = unseal(req.query.token, 'mailbox');
    if (!info.refresh_token || !info.access_token) throw new Error('invalid_handoff');
    const remaining = info.access_expires_at ? Math.max(0, Math.floor((info.access_expires_at - Date.now()) / 1000)) : Number(info.expires_in || 0);
    if (remaining <= 0) throw new Error('expired_handoff');
    return res.json({ failed: false, access_token: info.access_token, refresh_token: info.refresh_token,
      expires_in: remaining, refresh_token_expires_in: null, email: info.email || null,
      name: info.name || null, picture: info.picture || null });
  } catch (_) {
    return res.status(401).json({ failed: true, error: 'Invalid or expired connection token; reconnect.' });
  }
});





///////////////////////////////////////////////////////////////
///   Apple Calendar (iCloud CalDAV) — two-way sync          ///
///   Paste below the "Apple Login OAuth" section.           ///
///////////////////////////////////////////////////////////////
//
// API-ONLY version — no frontend UI in this file.
//   The Apple ID + app-specific password form now lives inside the Upward
//   app (AppleCalendarConnectDialog). This companion only verifies the
//   credentials against iCloud over CalDAV and returns a signed token.
//
// Why this is NOT OAuth:
//   Apple offers no OAuth scope for calendars. "Sign in with Apple" only
//   returns name + email. iCloud Calendar is reached through CalDAV
//   (https://caldav.icloud.com) using the member's Apple ID email and an
//   APP-SPECIFIC PASSWORD they create at https://account.apple.com.
//
// Reused env keys (already in .env for Sign in with Apple):
//   COMPANION_DOMAIN, COMPANION_SECRET (JWT token signing + local
//   credential encryption key derivation)
//   APPLE_CLIENT_ID (stored on the token for traceability only)
// No new Apple keys are required.
//
// IMPORTANT — credential encryption is SELF-CONTAINED:
//   An earlier version called the remote Encryption API via
//   ./encryption.js. When that API answered 404 the throw crashed the
//   whole companion process. This version encrypts locally with
//   AES-256-GCM using a key derived from COMPANION_SECRET, so no external
//   call can take the server down. Do NOT reintroduce the remote
//   encryption call here.
//
// CORS:
//   The app calls POST /login/apple/calendar/connect directly from the
//   browser, so that endpoint (and only that one) answers CORS preflight.
//   It is open to every origin so tenant and member custom domains work
//   without any env configuration.
//
// Endpoints:
//   POST /login/apple/calendar/connect   -> verify creds, return token + email (CORS-enabled)
//   POST /apple/calendar/whoami          -> Apple ID of a token (server use)
//   GET  /login/tokeninfo/apple          -> legacy alias of whoami
//   POST /apple/calendar/list            -> list calendars
//   POST /apple/calendar/busy            -> normalised busy blocks across calendars (inbound sync)
//   POST /apple/calendar/events          -> raw ICS objects in a range
//   POST /apple/calendar/event           -> create/update event (outbound sync)
//   POST /apple/calendar/event/delete    -> delete event
//   POST /apple/calendar/changes         -> incremental sync (sync-token)
//
// WHY /apple/calendar/whoami EXISTS:
//   The companion's "Sign in with Apple" section can already register
//   GET /login/tokeninfo/apple for login tokens. Express answers with the
//   FIRST matching route, so calendar tokens were sent to the login handler,
//   which returned no email — the app then showed "Apple did not return an
//   account to connect". The app now calls the unique /apple/calendar/whoami
//   path first.
//
// npm i tsdav   (CalDAV client; works with iCloud)

const { DAVClient } = require('tsdav');

const APPLE_CAL = {
  SERVER_URL: 'https://caldav.icloud.com',
  JWT_SECRET: process.env.COMPANION_SECRET,
  CLIENT_ID: process.env.APPLE_CLIENT_ID,
};

// Apple IDs are case-insensitive; app passwords are shown as "abcd-efgh-ijkl-mnop"
// and are often pasted with spaces or upper case. Normalise both before use.
const normAppleId = (v) => String(v ?? '').trim().toLowerCase();
const normAppPassword = (v) => String(v ?? '').replace(/\s+/g, '').toLowerCase();

// ---------------------------------------------------------------------------
// CORS for the browser-called connect endpoint
// ---------------------------------------------------------------------------
// Open by design: any Upward tenant domain (including member custom domains)
// may call the connect endpoint. Which sites show Apple Calendar is enforced
// at the app level (src/lib/apple-calendar-rollout.ts), not here.
function applyAppCors(req, res) {
  const origin = req.headers.origin;
  res.setHeader('Access-Control-Allow-Origin', origin || '*');
  if (origin) res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '600');
  return true;
}

// ---------------------------------------------------------------------------
// Local credential encryption (AES-256-GCM, key derived from COMPANION_SECRET)
// ---------------------------------------------------------------------------
function appleCalKey() {
  if (!APPLE_CAL.JWT_SECRET) throw new Error('COMPANION_SECRET is not set');
  return crypto.createHash('sha256').update(`apple-calendar:${APPLE_CAL.JWT_SECRET}`).digest();
}
function encryptAppleCred(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', appleCalKey(), iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  // iv | auth tag | ciphertext, base64 — one opaque value inside the JWT.
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}
function decryptAppleCred(stored) {
  const buf = Buffer.from(stored, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', appleCalKey(), buf.subarray(0, 12));
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
}

/**
 * Checks the credentials directly against iCloud before using tsdav, and finds
 * the member's real CalDAV host (p01…p180-caldav.icloud.com).
 *
 * Why: iCloud answers caldav.icloud.com with redirects to a partition host.
 * Node's fetch drops the Authorization header on cross-host redirects, so the
 * second hop is sent with no password and iCloud replies 401 — which looked
 * like "wrong password" even with the correct one. We follow redirects
 * manually and re-send the header on every hop.
 */
async function icloudPreflight(appleId, appPassword) {
  const auth = 'Basic ' + Buffer.from(`${appleId}:${appPassword}`, 'utf8').toString('base64');
  const body = '<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>';
  let url = `${APPLE_CAL.SERVER_URL}/`;
  for (let hop = 0; hop < 5; hop++) {
    const res = await fetch(url, {
      method: 'PROPFIND',
      redirect: 'manual',
      headers: { Authorization: auth, Depth: '0', 'Content-Type': 'application/xml; charset=utf-8' },
      body,
    });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      url = new URL(res.headers.get('location'), url).toString();
      continue;
    }
    if (res.status === 401 || res.status === 403) {
      const err = new Error(`iCloud rejected the credentials (${res.status})`);
      err.code = 'APPLE_AUTH';
      throw err;
    }
    if (res.status !== 207 && !res.ok) {
      const err = new Error(`iCloud returned ${res.status}`);
      err.code = 'APPLE_UNAVAILABLE';
      throw err;
    }
    return new URL(url).origin; // the partition host that accepted us
  }
  const err = new Error('Too many iCloud redirects');
  err.code = 'APPLE_UNAVAILABLE';
  throw err;
}

async function appleDavClient(appleId, appPassword, serverUrl = APPLE_CAL.SERVER_URL) {
  const client = new DAVClient({
    serverUrl,
    credentials: { username: appleId, password: appPassword },
    authMethod: 'Basic',
    defaultAccountType: 'caldav',
  });
  await client.login(); // throws on wrong Apple ID / app-specific password
  return client;
}

// Token = JWT wrapping locally encrypted credentials. Only the companion can open it.
function signAppleCalendarToken(appleId, appPassword, serverUrl) {
  return jwt.sign(
    { provider: 'apple_calendar', appleId, cred: encryptAppleCred(JSON.stringify({ appleId, appPassword, serverUrl })), cid: APPLE_CAL.CLIENT_ID },
    APPLE_CAL.JWT_SECRET,
  );
}
function openAppleCalendarToken(token) {
  const d = jwt.verify(token, APPLE_CAL.JWT_SECRET);
  if (d.provider !== 'apple_calendar') throw new Error('Wrong token type');
  return JSON.parse(decryptAppleCred(d.cred));
}
async function clientFromReq(req) {
  const token = req.body?.token || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) throw Object.assign(new Error('Missing token'), { status: 401 });
  const { appleId, appPassword, serverUrl } = openAppleCalendarToken(token);
  return appleDavClient(appleId, appPassword, serverUrl || APPLE_CAL.SERVER_URL);
}

// ---------------------------------------------------------------------------
// 1. Verify credentials, return signed token (called from the app's dialog)
// ---------------------------------------------------------------------------
app.options('/login/apple/calendar/connect', (req, res) => {
  applyAppCors(req, res);
  res.status(204).end();
});

app.post('/login/apple/calendar/connect', express.json(), async (req, res) => {
  applyAppCors(req, res);
  try {
    const body = req.body || {};
    const appleId = normAppleId(body.appleId);
    const appPassword = normAppPassword(body.appPassword);
    if (!appleId || !appPassword) return res.status(400).json({ error: 'Apple ID and app-specific password are required.' });
    if (!/^[a-z]{4}-?[a-z]{4}-?[a-z]{4}-?[a-z]{4}$/.test(appPassword)) {
      return res.status(400).json({ error: 'That does not look like an app-specific password. It has 16 letters, like abcd-efgh-ijkl-mnop. Your normal Apple Account password will not work.' });
    }
    const serverUrl = await icloudPreflight(appleId, appPassword);
    const client = await appleDavClient(appleId, appPassword, serverUrl);
    const calendars = (await client.fetchCalendars())
      .filter((c) => (c.components || []).includes('VEVENT'))
      .map((c) => ({ id: c.url, name: c.displayName, color: c.calendarColor || null }));
    res.json({ token: signAppleCalendarToken(appleId, appPassword, serverUrl), email: appleId, calendars });
  } catch (err) {
    const msg = String(err?.message || '');
    const auth = err?.code === 'APPLE_AUTH' || /401|403|unauthor|invalid credentials/i.test(msg);
    console.error('Apple calendar connect error:', err?.code || '', msg); // never logs the password
    res.status(auth ? 401 : 502).json({
      error: auth
        ? 'iCloud did not accept these details. Use the email you sign in to iCloud with, and a new app-specific password. Also make sure Calendars is turned on in iCloud settings on your iPhone, iPad or Mac.'
        : 'Could not reach iCloud Calendar. Please try again.',
    });
  }
});

// 2. Who owns this token (server-to-server; never returns the password)
app.post('/apple/calendar/whoami', express.json(), (req, res) => {
  try {
    const token = req.body?.token || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const { appleId } = openAppleCalendarToken(token);
    res.json({ provider: 'apple_calendar', email: appleId });
  } catch { res.status(401).json({ error: 'Invalid token' }); }
});
// Legacy alias. NOTE: if the Sign in with Apple section registers this same
// path earlier in the file, that handler wins — the app uses /whoami first.
app.get('/login/tokeninfo/apple', (req, res, next) => {
  try {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || req.query.token;
    const { appleId } = openAppleCalendarToken(token);
    res.json({ provider: 'apple_calendar', email: appleId });
  } catch { next(); }
});

// ---------------------------------------------------------------------------
// Calendar helpers
// ---------------------------------------------------------------------------
async function eventCalendars(client) {
  const cals = await client.fetchCalendars();
  return cals.filter((c) => (c.components || []).includes('VEVENT'));
}
/** "primary" / empty -> the member's default (first writable) iCloud calendar. */
async function resolveCalendarUrl(client, calendarId) {
  if (calendarId && calendarId !== 'primary') return calendarId;
  const cals = await eventCalendars(client);
  const pick = cals.find((c) => !/reminder|birthday|holiday/i.test(String(c.displayName || ''))) || cals[0];
  if (!pick) throw Object.assign(new Error('No iCloud calendar found. Turn on Calendars in iCloud settings.'), { status: 404 });
  return pick.url;
}

// --------------------------- minimal iCalendar parsing ---------------------
function unfold(ics) { return String(ics || '').replace(/\r\n/g, '\n').replace(/\n[ \t]/g, ''); }
function parseLine(line) {
  const i = line.indexOf(':');
  if (i < 0) return null;
  const left = line.slice(0, i);
  const value = line.slice(i + 1);
  const [name, ...rawParams] = left.split(';');
  const params = {};
  for (const p of rawParams) { const [k, v] = p.split('='); if (k) params[k.toUpperCase()] = (v || '').replace(/^"|"$/g, ''); }
  return { name: name.toUpperCase(), params, value };
}
function vevents(ics) {
  const out = []; let cur = null; let depth = 0;
  for (const line of unfold(ics).split('\n')) {
    if (/^BEGIN:VEVENT/i.test(line)) { cur = { props: {} }; depth = 0; continue; }
    if (!cur) continue;
    if (/^BEGIN:/i.test(line)) { depth++; continue; }       // VALARM etc.
    if (/^END:VEVENT/i.test(line)) { out.push(cur); cur = null; continue; }
    if (/^END:/i.test(line)) { depth--; continue; }
    if (depth > 0) continue;
    const p = parseLine(line);
    if (!p) continue;
    (cur.props[p.name] = cur.props[p.name] || []).push(p);
  }
  return out;
}
const textValue = (v) => String(v || '').replace(/\\n/gi, '\n').replace(/\\([,;\\])/g, '$1');

function tzOffsetMs(utcMs, tz) {
  const f = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const parts = Object.fromEntries(f.formatToParts(new Date(utcMs)).map((p) => [p.type, p.value]));
  const asUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour % 24, +parts.minute, +parts.second);
  return asUtc - utcMs;
}
/** Wall-clock time in an IANA zone -> UTC ms (falls back to UTC for unknown zones). */
function wallToUtc(y, mo, d, h, mi, s, tz) {
  const guess = Date.UTC(y, mo, d, h, mi, s);
  if (!tz) return guess;
  try {
    let t = guess - tzOffsetMs(guess, tz);
    t = guess - tzOffsetMs(t, tz);
    return t;
  } catch { return guess; }
}
/** Parses DTSTART/DTEND-style values. Returns { ms, allDay, wall, tz }. */
function parseDate(prop) {
  if (!prop) return null;
  const v = prop.value.trim();
  const m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?(Z)?)?$/.exec(v);
  if (!m) return null;
  const [, y, mo, d, h, mi, s, z] = m;
  const allDay = prop.params.VALUE === 'DATE' || h === undefined;
  const wall = { y: +y, mo: +mo - 1, d: +d, h: +(h || 0), mi: +(mi || 0), s: +(s || 0) };
  const tz = z ? null : prop.params.TZID || null;
  const ms = allDay || z || !tz ? Date.UTC(wall.y, wall.mo, wall.d, wall.h, wall.mi, wall.s) : wallToUtc(wall.y, wall.mo, wall.d, wall.h, wall.mi, wall.s, tz);
  return { ms, allDay, wall, tz };
}
function parseDuration(v) {
  const m = /^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(String(v || '').trim());
  if (!m) return 0;
  const sign = m[1] === '-' ? -1 : 1;
  return sign * ((+(m[2] || 0)) * 604800 + (+(m[3] || 0)) * 86400 + (+(m[4] || 0)) * 3600 + (+(m[5] || 0)) * 60 + (+(m[6] || 0))) * 1000;
}
const DAYS = ['SU', 'MO', 'TU', 'WE', 'TH', 'FR', 'SA'];
/** Expands an RRULE in wall time (only used when iCloud did not expand). */
function expandRule(start, rule, windowStart, windowEnd, cap = 500) {
  const r = Object.fromEntries(rule.split(';').map((kv) => kv.split('=')).map(([k, v]) => [k.toUpperCase(), v]));
  const freq = r.FREQ; const interval = Math.max(1, +(r.INTERVAL || 1));
  const count = r.COUNT ? +r.COUNT : Infinity;
  const until = r.UNTIL ? parseDate({ value: r.UNTIL, params: {} })?.ms ?? Infinity : Infinity;
  const byDay = r.BYDAY ? r.BYDAY.split(',').map((x) => DAYS.indexOf(x.slice(-2))).filter((x) => x >= 0) : null;
  const out = []; let n = 0;
  const toMs = (y, mo, d) => (start.allDay || !start.tz) ? Date.UTC(y, mo, d, start.wall.h, start.wall.mi, start.wall.s) : wallToUtc(y, mo, d, start.wall.h, start.wall.mi, start.wall.s, start.tz);
  const base = new Date(Date.UTC(start.wall.y, start.wall.mo, start.wall.d));
  for (let i = 0; i < 5000 && n < count && out.length < cap; i++) {
    let dates = [];
    const b = new Date(base);
    if (freq === 'DAILY') { b.setUTCDate(b.getUTCDate() + i * interval); dates = [b]; }
    else if (freq === 'WEEKLY') {
      b.setUTCDate(b.getUTCDate() + i * 7 * interval);
      const days = byDay && byDay.length ? byDay : [base.getUTCDay()];
      const weekStart = new Date(b); weekStart.setUTCDate(b.getUTCDate() - b.getUTCDay());
      dates = days.slice().sort().map((wd) => { const x = new Date(weekStart); x.setUTCDate(weekStart.getUTCDate() + wd); return x; }).filter((x) => x >= base);
    } else if (freq === 'MONTHLY') { b.setUTCMonth(b.getUTCMonth() + i * interval); if (b.getUTCDate() !== base.getUTCDate()) continue; dates = [b]; }
    else if (freq === 'YEARLY') { b.setUTCFullYear(b.getUTCFullYear() + i * interval); if (b.getUTCDate() !== base.getUTCDate()) continue; dates = [b]; }
    else break;
    let stop = false;
    for (const dt of dates) {
      const ms = toMs(dt.getUTCFullYear(), dt.getUTCMonth(), dt.getUTCDate());
      if (ms > until || ms > windowEnd) { stop = true; break; }
      n++; if (n > count) { stop = true; break; }
      if (ms >= windowStart - 86400000 * 2) out.push(ms);
    }
    if (stop) break;
  }
  return out;
}

/** Normalises one calendar object into busy blocks inside [start,end]. */
function busyBlocks(obj, calendarUrl, windowStart, windowEnd) {
  const evs = vevents(obj.data);
  const overrides = new Map();
  const masters = [];
  for (const ev of evs) {
    const rid = ev.props['RECURRENCE-ID']?.[0];
    if (rid) overrides.set(parseDate(rid)?.ms, ev); else masters.push(ev);
  }
  const blocks = [];
  const push = (ev, startMs, isOccurrence) => {
    const p = ev.props;
    const s = parseDate(p.DTSTART?.[0]);
    if (!s) return;
    const e = parseDate(p.DTEND?.[0]);
    const len = e ? e.ms - s.ms : p.DURATION ? parseDuration(p.DURATION[0].value) : (s.allDay ? 86400000 : 0);
    const endMs = startMs + Math.max(len, 0);
    if (endMs < windowStart || startMs > windowEnd) return;
    blocks.push({
      id: isOccurrence ? `${obj.url}#${new Date(startMs).toISOString()}` : obj.url,
      url: obj.url,
      etag: obj.etag || null,
      calendarId: calendarUrl,
      uid: p.UID?.[0]?.value || null,
      title: textValue(p.SUMMARY?.[0]?.value) || 'Busy',
      start: new Date(startMs).toISOString(),
      end: new Date(endMs).toISOString(),
      allDay: s.allDay,
      busy: String(p.TRANSP?.[0]?.value || '').toUpperCase() !== 'TRANSPARENT',
      cancelled: String(p.STATUS?.[0]?.value || '').toUpperCase() === 'CANCELLED',
      bookingId: p['X-UPWARD-BOOKING-ID']?.[0]?.value || null,
    });
  };
  // iCloud usually expands recurrences itself (several VEVENTs with RECURRENCE-ID).
  const expanded = masters.length === 0 || evs.length > 1;
  for (const ev of masters) {
    const s = parseDate(ev.props.DTSTART?.[0]);
    if (!s) continue;
    const rule = ev.props.RRULE?.[0]?.value;
    if (!rule) { push(ev, s.ms, false); continue; }
    const ex = new Set((ev.props.EXDATE || []).flatMap((x) => x.value.split(',').map((v) => parseDate({ value: v, params: x.params })?.ms)));
    for (const ms of expandRule(s, rule, windowStart, windowEnd)) {
      if (ex.has(ms) || overrides.has(ms)) continue;
      push(ev, ms, true);
    }
  }
  for (const [ms, ev] of overrides) if (ms != null) push(ev, parseDate(ev.props.DTSTART?.[0])?.ms ?? ms, true);
  void expanded;
  return blocks;
}

// 3. List calendars
app.post('/apple/calendar/list', express.json(), async (req, res) => {
  try {
    const client = await clientFromReq(req);
    const cals = await eventCalendars(client);
    res.json(cals.map((c) => ({ id: c.url, name: c.displayName, color: c.calendarColor || null, syncToken: c.syncToken || null })));
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});

// 4a. Busy blocks for inbound sync. body: { token, calendarId?, start, end }
//     calendarId omitted / "primary" -> every iCloud calendar of the member.
app.post('/apple/calendar/busy', express.json(), async (req, res) => {
  try {
    const { calendarId, start, end } = req.body || {};
    const ws = Date.parse(start); const we = Date.parse(end);
    if (!Number.isFinite(ws) || !Number.isFinite(we) || we <= ws) return res.status(400).json({ error: 'start and end are required' });
    const client = await clientFromReq(req);
    const cals = calendarId && calendarId !== 'primary' ? [{ url: calendarId }] : await eventCalendars(client);
    const events = [];
    for (const cal of cals) {
      const objs = await client.fetchCalendarObjects({
        calendar: { url: cal.url },
        timeRange: { start: new Date(ws).toISOString(), end: new Date(we).toISOString() },
        expand: true,
      });
      for (const o of objs) {
        try { events.push(...busyBlocks(o, cal.url, ws, we)); } catch (err) { console.error('Apple busy parse error:', err?.message); }
      }
    }
    res.json({ events });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});

// 4b. Raw events. body: { token, calendarId, start, end }
app.post('/apple/calendar/events', express.json(), async (req, res) => {
  try {
    const { calendarId, start, end } = req.body;
    const client = await clientFromReq(req);
    const url = await resolveCalendarUrl(client, calendarId);
    const objs = await client.fetchCalendarObjects({ calendar: { url }, timeRange: { start, end }, expand: true });
    res.json(objs.map((o) => ({ url: o.url, etag: o.etag, ics: o.data })));
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});

// 5. Create / update event (outbound sync). body: { token, calendarId?, uid, ics, url? }
//    An update whose event was deleted in iCloud is re-created.
app.post('/apple/calendar/event', express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const { calendarId, uid, ics, url } = req.body || {};
    if (!ics || !/BEGIN:VCALENDAR/.test(ics)) return res.status(400).json({ error: 'ics required' });
    const client = await clientFromReq(req);
    if (url) {
      const r = await client.updateCalendarObject({ calendarObject: { url, data: ics } });
      if (r.ok) return res.json({ url, etag: r.headers.get('etag') });
      if (r.status !== 404 && r.status !== 410 && r.status !== 412) return res.status(r.status).json({ error: `iCloud returned ${r.status}` });
    }
    const calUrl = await resolveCalendarUrl(client, calendarId);
    const name = `${String(uid || crypto.randomUUID()).replace(/[^A-Za-z0-9._-]/g, '_')}.ics`;
    const target = new URL(name, calUrl.endsWith('/') ? calUrl : `${calUrl}/`).toString();
    let r = await client.createCalendarObject({ calendar: { url: calUrl.endsWith('/') ? calUrl : `${calUrl}/` }, filename: name, iCalString: ics });
    if (r.status === 412) r = await client.updateCalendarObject({ calendarObject: { url: target, data: ics } }); // already exists
    if (!r.ok) return res.status(r.status).json({ error: `iCloud returned ${r.status}` });
    res.json({ url: target, etag: r.headers.get('etag'), calendarId: calUrl });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});

// 6. Delete event. body: { token, url }
app.post('/apple/calendar/event/delete', express.json(), async (req, res) => {
  try {
    const client = await clientFromReq(req);
    const r = await client.deleteCalendarObject({ calendarObject: { url: req.body.url } });
    res.json({ ok: r.ok || r.status === 404 || r.status === 410 });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});

// 7. Incremental changes. body: { token, calendarId, syncToken }
app.post('/apple/calendar/changes', express.json(), async (req, res) => {
  try {
    const { calendarId, syncToken } = req.body;
    const client = await clientFromReq(req);
    const url = await resolveCalendarUrl(client, calendarId);
    const r = await client.smartCollectionSync({ collection: { url, syncToken, objects: [] }, method: 'webdav', detailedResult: true });
    res.json({ syncToken: r.syncToken, created: r.objects.created, updated: r.objects.updated, deleted: r.objects.deleted });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});




///////////////////////////////////////////////////
//////  LINKEDIN SOCIAL OAUTH (SOCIALIZER)  ///////
///////////////////////////////////////////////////
// Paste this whole block in server.js ABOVE the final 404 handler
// (app.use((req, res) => { ... res.status(404) ... })) and BELOW the
// existing `const crypto = require('crypto');` line.
// Uses the crypto, jwt, fetch and express already imported in this file.
//
// Required env vars:
//   COMPANION_SECRET
//   LINKEDIN_CLIENT_ID, LINKEDIN_CLIENT_SECRET
// Which sites may connect LinkedIn is decided by the Upward app, not here.
// Any https origin may start the flow; the token handoff is sealed with
// COMPANION_SECRET so only the Upward app server can open it.
// LinkedIn app: add products "Sign In with LinkedIn using OpenID Connect"
// and "Share on LinkedIn"; callback URL must be exactly
// https://services.upward.page/social/oauth/linkedin/callback
// Scopes requested: openid profile w_member_social

const LINKEDIN_PROVIDER = 'linkedin';
const LINKEDIN_AUTHORIZE_URL = 'https://www.linkedin.com/oauth/v2/authorization';
const LINKEDIN_TOKEN_URL = 'https://www.linkedin.com/oauth/v2/accessToken';
const LINKEDIN_SCOPES = 'openid profile w_member_social';
const LINKEDIN_CALLBACK_URL = 'https://services.upward.page/social/oauth/linkedin/callback';
const linkedinValidOrigin = (value) => {
  try { return typeof value === 'string' && value.startsWith('https://') && new URL(value).origin === value; } catch { return false; }
};

function linkedinConfig() {
  if (!process.env.COMPANION_SECRET || !process.env.LINKEDIN_CLIENT_ID || !process.env.LINKEDIN_CLIENT_SECRET) {
    throw new Error('Provider unavailable');
  }
}

const linkedinChallengeFor = (verifier) =>
  crypto.createHash('sha256').update(verifier).digest('base64url');

function linkedinSeal(value, secret) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    'aes-256-gcm',
    crypto.createHash('sha256').update(secret).digest(),
    iv,
  );
  const data = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64url');
}

function linkedinOpen(value, secret) {
  const data = Buffer.from(value, 'base64url');
  if (data.length < 29 || data.length > 16384) throw new Error('Invalid handoff');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    crypto.createHash('sha256').update(secret).digest(),
    data.subarray(0, 12),
  );
  decipher.setAuthTag(data.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString());
}

function linkedinSafeJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

function linkedinPopupHtml(origin, payload) {
  return `<!doctype html><html><head><meta name="referrer" content="no-referrer"><title>LinkedIn account connection</title></head><body><p>You can close this window.</p><script>if(window.opener){window.opener.postMessage(${linkedinSafeJson(payload)},${linkedinSafeJson(origin)});window.close();}</script></body></html>`;
}

function linkedinReadState(state) {
  const s = jwt.verify(state, process.env.COMPANION_SECRET, {
    algorithms: ['HS256'],
    audience: 'social-oauth',
    issuer: 'https://services.upward.page',
  });
  if (
    s.provider !== LINKEDIN_PROVIDER ||
    !linkedinValidOrigin(s.origin) ||
    !s.appState ||
    !s.challenge ||
    s.redirect !== LINKEDIN_CALLBACK_URL
  ) {
    throw new Error('Invalid state');
  }
  return s;
}

app.get('/social/oauth/capabilities', (_req, res) => {
  res.set('Cache-Control', 'no-store');
  let providers = [];
  try {
    linkedinConfig();
    providers = [LINKEDIN_PROVIDER];
  } catch {}
  res.json({ providers });
});

app.get('/social/oauth/linkedin/start', (req, res) => {
  try {
    linkedinConfig();
    const { origin: target, state: appState, challenge } = req.query;
    if (
      !linkedinValidOrigin(target)
    ) {
      throw new Error('Invalid origin');
    }
    if (
      typeof appState !== 'string' ||
      appState.length > 8192 ||
      !appState ||
      typeof challenge !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(challenge)
    ) {
      throw new Error('Invalid request');
    }
    const state = jwt.sign(
      {
        provider: LINKEDIN_PROVIDER,
        origin: target,
        appState,
        challenge,
        redirect: LINKEDIN_CALLBACK_URL,
        nonce: crypto.randomBytes(32).toString('base64url'),
      },
      process.env.COMPANION_SECRET,
      { algorithm: 'HS256', expiresIn: '10m', audience: 'social-oauth', issuer: 'https://services.upward.page' },
    );
    const url = new URL(LINKEDIN_AUTHORIZE_URL);
    // LinkedIn confidential web clients do not use PKCE at the provider;
    // the handoff back to Upward is separately PKCE-bound.
    url.search = new URLSearchParams({
      client_id: process.env.LINKEDIN_CLIENT_ID,
      redirect_uri: LINKEDIN_CALLBACK_URL,
      response_type: 'code',
      scope: LINKEDIN_SCOPES,
      state,
    }).toString();
    res.set('Cache-Control', 'no-store');
    res.redirect(url.toString());
  } catch {
    res.status(400).json({ error: 'Connection unavailable or invalid request.' });
  }
});

app.get('/social/oauth/linkedin/callback', (req, res) => {
  try {
    linkedinConfig();
    const s = linkedinReadState(req.query.state);
    const payload = { source: 'companion-social-oauth', provider: LINKEDIN_PROVIDER, state: s.appState };
    if (req.query.error) {
      Object.assign(payload, { status: 'error', error: 'Authorization was declined.' });
    } else {
      if (typeof req.query.code !== 'string' || !req.query.code || req.query.code.length > 8192) {
        throw new Error('Missing code');
      }
      Object.assign(payload, {
        status: 'success',
        ticket: linkedinSeal(
          {
            provider: LINKEDIN_PROVIDER,
            code: req.query.code,
            redirect: s.redirect,
            challenge: s.challenge,
            appState: s.appState,
            expires: Date.now() + 120000,
          },
          process.env.COMPANION_SECRET,
        ),
      });
    }
    res.set({
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; frame-ancestors 'none'",
    });
    res.type('html').send(linkedinPopupHtml(s.origin, payload));
  } catch {
    res.status(400).send('Invalid or expired authorization. Close this window and reconnect.');
  }
});

app.post('/social/oauth/linkedin/exchange', express.json(), async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    linkedinConfig();
    const { ticket, verifier, state } = req.body || {};
    if (
      typeof ticket !== 'string' ||
      ticket.length > 22000 ||
      typeof verifier !== 'string' ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(verifier)
    ) {
      throw new Error('Invalid proof');
    }
    const t = linkedinOpen(ticket, process.env.COMPANION_SECRET);
    if (
      t.provider !== LINKEDIN_PROVIDER ||
      t.redirect !== LINKEDIN_CALLBACK_URL ||
      t.expires <= Date.now() ||
      t.appState !== state ||
      t.challenge !== linkedinChallengeFor(verifier)
    ) {
      throw new Error('Invalid proof');
    }
    const response = await fetch(LINKEDIN_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: t.code,
        redirect_uri: t.redirect,
        client_id: process.env.LINKEDIN_CLIENT_ID,
        client_secret: process.env.LINKEDIN_CLIENT_SECRET,
      }),
      signal: AbortSignal.timeout(20000),
    });
    if (!response.ok) throw new Error('Exchange failed');
    const token = await response.json();
    if (typeof token.access_token !== 'string' || !token.access_token) throw new Error('No token');
    const me = await fetch('https://api.linkedin.com/v2/userinfo', {
      headers: { Authorization: `Bearer ${token.access_token}` },
      signal: AbortSignal.timeout(20000),
    });
    if (!me.ok) throw new Error('Profile unavailable');
    const profile = await me.json();
    if (!profile.sub) throw new Error('Profile unavailable');
    const accounts = [{ id: String(profile.sub), name: profile.name || 'LinkedIn account', type: 'profile' }];
    res.json({
      accounts,
      accessToken: token.access_token,
      ...(token.refresh_token ? { refreshToken: token.refresh_token } : {}),
      ...(Number(token.expires_in) > 0
        ? { expiresAt: new Date(Date.now() + Number(token.expires_in) * 1000).toISOString() }
        : {}),
      scopes: String(token.scope || LINKEDIN_SCOPES).split(/[ ,]+/).filter(Boolean),
    });
  } catch {
    res.status(400).json({ error: 'Connection could not be verified. Reconnect or check provider permissions.' });
  }
});

// ///////////// END LINKEDIN SOCIAL OAUTH /////////////



///////////////////////////////////////////////////
///////////         Server        /////////////////
///////////////////////////////////////////////////

app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

const PORT = process.env.PORT || 3020;
const server = app.listen(PORT, () => {
  console.log(`✅ Server running at port ${PORT}`);
});

companion.socket(server, options);
