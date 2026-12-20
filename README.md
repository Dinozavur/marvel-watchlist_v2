# Marvel Watchlist (Cloudflare Pages + Functions + D1)
## Deploy
1. `npm i -g wrangler && wrangler login`
2. `wrangler d1 create marvel-watchlist` → paste `database_id` into `wrangler.toml`
3. `wrangler d1 execute marvel-watchlist --remote --file=schema.sql`
4. Get a TMDB **API Read Access Token** (themoviedb.org → Settings → API).
5. `wrangler pages project create marvel-watchlist --production-branch main`
6. `wrangler pages secret put TMDB_TOKEN --project-name marvel-watchlist` (paste token; it never reaches the browser)
7. `wrangler pages deploy public --project-name marvel-watchlist` (the `functions/` folder is picked up automatically; bind D1 as `DB` under Pages → Settings → Bindings if not read from wrangler.toml)
## Local dev
`wrangler d1 execute marvel-watchlist --local --file=schema.sql`, put `TMDB_TOKEN=...` in `.dev.vars`, then `wrangler pages dev public --d1 DB`.
## Notes
- TMDB IDs are resolved server-side by exact title + release year, then cached in D1 (`tmdb_cache`), so nothing is hard-coded or guessed.
- Passwords: PBKDF2-SHA256 (100k iterations) with per-user salt. Sessions: random token, only its SHA-256 stored, HttpOnly Secure cookie.
