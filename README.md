# Study Notes

Personal study notes app: notebooks of blank, PDF and photo pages you can write on with a pen (Apple Pencil, Windows pen or mouse). Install it from the browser ("Add to Home Screen" / "Install app").

- `public/index.html` — the whole app (single file).
- `public/sw.js`, `public/manifest.webmanifest`, icons — offline support and home-screen install.
- `src/worker.js` — Cloudflare Worker: serves `public/` and the Google sign-in helper (`/auth/*`).
- `wrangler.jsonc` — Cloudflare config. Pushing to `main` deploys automatically.

## Sync
Everything is saved on the device first (IndexedDB), then uploaded in the background to a
"Study Notes" folder in the user's Google Drive (`drive.file` permission: the app only sees files it created).
Each notebook is `nb_<id>.json`, each page's ink is `ink_<pageId>.json`, PDFs/photos are stored by id.
Devices poll Drive's change list every 20 s while open; edits made on two devices are merged (three-way, by item id).

## Sign-in helper
`/auth/login` → Google → `/auth/callback` exchanges the code using `GOOGLE_CLIENT_SECRET` (a Cloudflare secret)
and stores the refresh token AES-GCM-encrypted in an HttpOnly cookie on the device. `/auth/token` returns a
fresh 1-hour access token. Nothing is stored server-side.
