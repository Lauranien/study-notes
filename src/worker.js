// Study Notes sign-in helper.
// Serves the app's files and handles Google sign-in so the app can stay signed in to
// Google Drive on its own. It stores nothing: the long-lived Google "refresh token" is
// encrypted with a key only this helper knows and kept in a cookie on the user's device.

const SCOPE = 'https://www.googleapis.com/auth/drive.file';
const COOKIE = 'sn_rt';
const MAX_AGE = 400 * 24 * 3600; // browsers cap cookies at ~400 days

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      switch (url.pathname) {
        case '/auth/login': return login(url, env);
        case '/auth/callback': return await callback(req, url, env);
        case '/auth/token': return await token(req, env);
        case '/auth/logout': return logout(req, env);
      }
    } catch (e) {
      return json({ error: 'helper_error', message: String(e && e.message || e) }, 500);
    }
    return env.ASSETS.fetch(req);
  },
};

const redirectUri = url => url.origin + '/auth/callback';

function login(url, env) {
  const state = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const g = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  g.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri(url), response_type: 'code',
    scope: SCOPE, access_type: 'offline', prompt: 'consent', include_granted_scopes: 'true', state,
  });
  return new Response(null, { status: 302, headers: {
    Location: g.toString(),
    'Set-Cookie': `sn_state=${state}; Path=/auth; Max-Age=900; HttpOnly; Secure; SameSite=Lax`,
  } });
}

async function callback(req, url, env) {
  const back = msg => new Response(null, { status: 302, headers: { Location: '/#signin=' + encodeURIComponent(msg) } });
  const err = url.searchParams.get('error');
  if (err) return back(err === 'access_denied' ? 'cancelled' : 'error:' + err);
  const state = url.searchParams.get('state'), code = url.searchParams.get('code');
  if (!code || !state || cookie(req, 'sn_state') !== state) return back('error:state');
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({
    code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET,
    redirect_uri: redirectUri(url), grant_type: 'authorization_code',
  }) });
  const t = await r.json();
  if (!r.ok || !t.refresh_token) return back('error:' + (t.error || 'no_refresh_token'));
  const sealed = await seal(env, t.refresh_token);
  const h = new Headers({ Location: '/#signin=ok' });
  h.append('Set-Cookie', `${COOKIE}=${sealed}; Path=/auth; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax`);
  h.append('Set-Cookie', 'sn_state=; Path=/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
  return new Response(null, { status: 302, headers: h });
}

async function token(req, env) {
  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  // Only the app's own pages may ask (blocks other websites).
  const origin = req.headers.get('Origin');
  if (origin && origin !== new URL(req.url).origin) return json({ error: 'origin' }, 403);
  const c = cookie(req, COOKIE);
  if (!c) return json({ error: 'signed_out' }, 401);
  let rt;
  try { rt = await unseal(env, c); } catch { return json({ error: 'signed_out' }, 401, clear()); }
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, refresh_token: rt, grant_type: 'refresh_token',
  }) });
  const t = await r.json();
  if (!r.ok) {
    if (t.error === 'invalid_grant') return json({ error: 'signed_out' }, 401, clear());
    return json({ error: 'google_' + (t.error || r.status) }, 502);
  }
  // Refresh the cookie's lifetime each time it is used.
  return json({ access_token: t.access_token, expires_in: t.expires_in }, 200,
    { 'Set-Cookie': `${COOKIE}=${c}; Path=/auth; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax` });
}

function logout(req) {
  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  return json({ ok: true }, 200, clear());
}

const clear = () => ({ 'Set-Cookie': `${COOKIE}=; Path=/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax` });
const json = (d, status = 200, headers = {}) => new Response(JSON.stringify(d), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } });
function cookie(req, name) {
  for (const p of (req.headers.get('Cookie') || '').split(/;\s*/)) { const i = p.indexOf('='); if (p.slice(0, i) === name) return p.slice(i + 1); }
  return null;
}

// AES-GCM with a key derived from the client secret (never leaves Cloudflare).
async function key(env) {
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('study-notes-seal:' + env.GOOGLE_CLIENT_SECRET));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function seal(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(env), new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return b64u(out);
}
async function unseal(env, s) {
  const b = unb64u(s);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, await key(env), b.slice(12));
  return new TextDecoder().decode(pt);
}
function b64u(bytes) { let s = ''; for (const x of bytes) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64u(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); const bin = atob(s); return Uint8Array.from(bin, c => c.charCodeAt(0)); }
