// ============================================================
// Motamot Survey App - Manual password reset server
// Single-file Cloudflare Worker (free tier).
//
// What it does:
//   The Master Admin (and only the Master Admin) can set a new
//   password for a customer. Firebase does not allow this from
//   the browser, so this tiny server does it with the Firebase
//   Admin credentials, kept secret inside Cloudflare.
//
// Required Cloudflare settings (Settings > Variables and Secrets):
//   FIREBASE_SERVICE_ACCOUNT_JSON  (Secret)  - full JSON key file
//                                              content from Firebase
//                                              Console > Project
//                                              settings > Service
//                                              accounts > Generate
//                                              new private key.
//   FIREBASE_API_KEY               (Text)    - the public web apiKey
//                                              from firebase-config.js
//
// Never put the service account JSON in the website code or in
// GitHub. It lives only as a Cloudflare secret.
// ============================================================

const ALLOWED_ORIGINS = new Set([
  'https://xn--e6bfxy1c8a.xn--45bl4db.xn--54b7fta0cc',
  'http://xn--e6bfxy1c8a.xn--45bl4db.xn--54b7fta0cc',
  'https://mdistiakislam.github.io',
]);

const MAX_BODY_BYTES = 8192;
const SCOPES = [
  'https://www.googleapis.com/auth/identitytoolkit',
  'https://www.googleapis.com/auth/datastore',
].join(' ');

// In-memory cache for the Google OAuth access token (per isolate).
let cachedToken = null; // { value, expiresAt }

function corsHeaders(origin) {
  if (!origin || !ALLOWED_ORIGINS.has(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}

function json(origin, status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(origin) },
  });
}

function base64UrlEncode(bytes) {
  let binary = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlEncodeText(text) {
  return base64UrlEncode(new TextEncoder().encode(text));
}

function pemToArrayBuffer(pem) {
  const b64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/, '')
    .replace(/-----END PRIVATE KEY-----/, '')
    .replace(/\s+/g, '');
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

// Exchange the service account key for a Google OAuth access token
// by signing a JWT (RS256) with WebCrypto.
async function getAccessToken(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.expiresAt > now + 60) return cachedToken.value;

  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = {
    iss: serviceAccount.client_email,
    sub: serviceAccount.client_email,
    aud: serviceAccount.token_uri || 'https://oauth2.googleapis.com/token',
    scope: SCOPES,
    iat: now,
    exp: now + 3600,
  };
  const unsigned =
    base64UrlEncodeText(JSON.stringify(header)) + '.' +
    base64UrlEncodeText(JSON.stringify(claims));

  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(serviceAccount.private_key),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(unsigned)
  );
  const jwt = unsigned + '.' + base64UrlEncode(new Uint8Array(signature));

  const res = await fetch(claims.aud, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwt,
    }),
  });
  if (!res.ok) throw new Error('token_exchange_failed');
  const data = await res.json();
  if (!data.access_token) throw new Error('token_exchange_failed');
  cachedToken = {
    value: data.access_token,
    expiresAt: now + (Number(data.expires_in) || 3600),
  };
  return cachedToken.value;
}

// Verify the caller's Firebase ID token and return their uid.
async function verifyCaller(idToken, apiKey) {
  const res = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' +
      encodeURIComponent(apiKey),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    }
  );
  if (!res.ok) return null;
  const data = await res.json();
  const user = data && data.users && data.users[0];
  return user && user.localId ? user.localId : null;
}

// Read settings/site from Firestore and return masterUid.
async function readMasterUid(projectId, accessToken) {
  const url =
    'https://firestore.googleapis.com/v1/projects/' +
    encodeURIComponent(projectId) +
    '/databases/(default)/documents/settings/site';
  const res = await fetch(url, {
    headers: { Authorization: 'Bearer ' + accessToken },
  });
  if (!res.ok) return null;
  const doc = await res.json();
  const field = doc && doc.fields && doc.fields.masterUid;
  return field && field.stringValue ? field.stringValue : null;
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '';

    if (request.method === 'OPTIONS') {
      if (!ALLOWED_ORIGINS.has(origin)) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (request.method !== 'POST') {
      return json(origin, 405, { ok: false, error: 'method_not_allowed' });
    }
    if (!ALLOWED_ORIGINS.has(origin)) {
      return json(origin, 403, { ok: false, error: 'origin_not_allowed' });
    }

    const declaredLength = Number(request.headers.get('Content-Length') || 0);
    if (declaredLength > MAX_BODY_BYTES) {
      return json(origin, 413, { ok: false, error: 'body_too_large' });
    }
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) {
      return json(origin, 413, { ok: false, error: 'body_too_large' });
    }

    let body;
    try {
      body = JSON.parse(raw);
    } catch (e) {
      return json(origin, 400, { ok: false, error: 'invalid_json' });
    }

    const idToken = typeof body.idToken === 'string' ? body.idToken : '';
    const targetUid = typeof body.targetUid === 'string' ? body.targetUid.trim() : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

    if (!idToken) return json(origin, 401, { ok: false, error: 'missing_id_token' });
    if (!targetUid) return json(origin, 400, { ok: false, error: 'missing_target_uid' });
    if (newPassword.length < 8) {
      return json(origin, 400, { ok: false, error: 'password_too_short' });
    }

    if (!env.FIREBASE_SERVICE_ACCOUNT_JSON || !env.FIREBASE_API_KEY) {
      return json(origin, 500, { ok: false, error: 'server_not_configured' });
    }

    let serviceAccount;
    try {
      serviceAccount = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
    } catch (e) {
      return json(origin, 500, { ok: false, error: 'server_not_configured' });
    }
    if (!serviceAccount.client_email || !serviceAccount.private_key || !serviceAccount.project_id) {
      return json(origin, 500, { ok: false, error: 'server_not_configured' });
    }

    try {
      // 1) Who is calling?
      const callerUid = await verifyCaller(idToken, env.FIREBASE_API_KEY);
      if (!callerUid) return json(origin, 401, { ok: false, error: 'invalid_id_token' });

      // 2) Is the caller the Master Admin?
      const accessToken = await getAccessToken(serviceAccount);
      const masterUid = await readMasterUid(serviceAccount.project_id, accessToken);
      if (!masterUid || masterUid !== callerUid) {
        return json(origin, 403, { ok: false, error: 'not_master_admin' });
      }
      if (targetUid === masterUid) {
        return json(origin, 400, { ok: false, error: 'cannot_reset_master' });
      }

      // 3) Set the customer's new password.
      const res = await fetch(
        'https://identitytoolkit.googleapis.com/v1/accounts:update?key=' +
          encodeURIComponent(env.FIREBASE_API_KEY),
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer ' + accessToken,
          },
          body: JSON.stringify({
            localId: targetUid,
            password: newPassword,
            returnSecureToken: false,
          }),
        }
      );
      if (!res.ok) {
        // Do not echo Google's error body back; keep it generic.
        return json(origin, 502, { ok: false, error: 'password_update_failed' });
      }
      return json(origin, 200, { ok: true });
    } catch (e) {
      // Never log the password, ID token, or service account key.
      return json(origin, 500, { ok: false, error: 'server_error' });
    }
  },
};
