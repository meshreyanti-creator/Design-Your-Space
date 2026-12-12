# Atlas Interiors

Public catalogue front end plus a protected admin area at `/admin`.

```
index.html, css/, js/        Public site (unchanged)
admin/                       Sign-in page, dashboard, styles, scripts
api/admin/[action].js        Login, logout, session, change-password, forgot
api/_lib/auth.js             Env config, Redis, hashing, signed cookies, rate limit
vercel.json                  /admin routes, security headers
```

## Deploy on Vercel
1. Push this folder to GitHub and import it in Vercel (no build command needed).
2. **Settings > Environment Variables** (Production and Preview), then redeploy:
   - `ADMIN_ID`: your admin username
   - `ADMIN_PASSWORD`: the starting password
   - `ADMIN_SECRET`: a long random string (e.g. `openssl rand -base64 32`)
3. **Storage / Marketplace:** connect **Upstash for Redis** to the project. It adds the
   `UPSTASH_REDIS_REST_URL/TOKEN` (or `KV_REST_API_URL/TOKEN`) variables automatically.
   Redis is needed to save a changed password and for reliable login rate limiting.
4. Open `https://your-domain/admin`, sign in, and you land on `/admin/dashboard`.

These variables are read only by the serverless function. They never reach the browser.

## How it behaves
- **Sign in** needs the admin ID and password. `ADMIN_SECRET` is never typed on the site: it stays in Vercel and signs session cookies and reset codes.
- **Password change** (Dashboard > Password & security) stores a salted scrypt hash in Redis.
  From then on that password replaces `ADMIN_PASSWORD`, and every other device is signed out.
- **Forgot password** on the sign-in page: enter the admin ID, and the site generates a one-time
  8-digit code and prints it to your Vercel **Logs** (line "ADMIN PASSWORD RESET"). Enter the code and
  a new password. Only someone with access to your Vercel project can read it. The code lasts
  15 minutes, works once, and is burned after 5 wrong guesses.
- To go back to the `ADMIN_PASSWORD` value, delete the Redis key `atlas:admin:pw`.
- After 5 failed attempts an IP is locked for 15 minutes. Sessions last 8 hours.

## Local test
`npm i -g vercel`, `vercel link`, `vercel env pull .env.local`, then `vercel dev`.
