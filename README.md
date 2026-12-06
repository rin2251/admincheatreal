# Key Panel (Vercel)

Serverless key panel: static UI in `public/`, one function in `api/index.js`, data in Redis.
Database: either a `REDIS_URL` (any Redis, e.g. Vercel Redis) or Upstash REST variables (KV_REST_API_URL / KV_REST_API_TOKEN).
Only dependency: `redis` (used when REDIS_URL is the only database variable).

## Deploy
1. Put this folder in a GitHub repo (or use `npx vercel` from a PC) and import it at vercel.com/new. Framework preset: Other.
2. In the project: Storage -> Marketplace -> Upstash Redis -> create and connect to this project.
   This adds KV_REST_API_URL / KV_REST_API_TOKEN (or UPSTASH_REDIS_REST_*) automatically.
3. Settings -> Environment Variables:
   - SESSION_SECRET  long random string (e.g. `openssl rand -hex 32`)  [required]
   - ADMIN_USER, ADMIN_PASS  first admin, created on the first login attempt when no admin exists
   - KEY_PREFIX  e.g. PHTM (optional, default KEY)
4. Redeploy. Open https://<project>.vercel.app and sign in.
After the first admin exists you may remove ADMIN_PASS.

## App / website API
    POST https://<project>.vercel.app/api/verify   Content-Type: application/json
    (fallback that always reaches the function: POST https://<project>.vercel.app/api?r=verify)
    { "key": "REAL-XXXX-XXXX-XXXX", "deviceId": "unique-device-id", "deviceName": "iPhone" }
    -> { "valid": true, "expiresAt": 1799136368213 }  or  { "valid": false, "error": "..." }
First successful verify binds the key to the device and starts the day countdown.
