const enc = new TextEncoder();

const hex = b =>
  [...new Uint8Array(b)]
    .map(x => x.toString(16).padStart(2, '0'))
    .join('');

const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));

const pbk = async (pw, salt) => {
  const k = await crypto.subtle.importKey(
    'raw',
    enc.encode(pw),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  return hex(await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    hash: 'SHA-256',
    salt: enc.encode(salt),
    iterations: 100000
  }, k, 256));
};

const sha = async t =>
  hex(await crypto.subtle.digest('SHA-256', enc.encode(t)));

const J = (o, s = 200, h = {}) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: {
      'content-type': 'application/json',
      ...h
    }
  });

const cookie = (t, age) =>
  `s=${t}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;

async function user(req, env) {
  const m = (req.headers.get('cookie') || '')
    .match(/(?:^|; )s=([a-f0-9]+)/);

  if (!m) return null;

  return await env.DB.prepare(
    'SELECT u.id,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?1 AND s.exp>?2'
  ).bind(await sha(m[1]), Date.now()).first();
}

async function login(env, id) {
  const t = rnd(32);

  await env.DB.prepare(
    'INSERT INTO sessions VALUES(?1,?2,?3)'
  ).bind(await sha(t), id, Date.now() + 2592e6).run();

  return cookie(t, 2592000);
}

export async function onRequest({ request: req, env }) {
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/api\//, '').split('/');
  const M = req.method;

  try {

    // REGISTER
    if (p[0] === 'register' && M === 'POST') {
      const { email, password } = await req.json();

      if (
        !/^\S+@\S+\.\S+$/.test(email || '') ||
        (password || '').length < 8
      ) {
        return J({ error: 'bad_input' }, 400);
      }

      const salt = rnd(16);
      const e = email.toLowerCase();

      try {
        const r = await env.DB.prepare(
          'INSERT INTO users(email,salt,hash,created) VALUES(?1,?2,?3,?4)'
        ).bind(
          e,
          salt,
          await pbk(password, salt),
          Date.now()
        ).run();

        return J({ email: e }, 200, {
          'set-cookie': await login(env, r.meta.last_row_id)
        });

      } catch {
        return J({ error: 'exists' }, 409);
      }
    }

    // LOGIN
    if (p[0] === 'login' && M === 'POST') {
      const { email, password } = await req.json();

      const u = await env.DB.prepare(
        'SELECT * FROM users WHERE email=?1'
      ).bind((email || '').toLowerCase()).first();

      if (!u || await pbk(password || '', u.salt) !== u.hash) {
        return J({ error: 'invalid' }, 401);
      }

      return J({ email: u.email }, 200, {
        'set-cookie': await login(env, u.id)
      });
    }

    // LOGOUT
    if (p[0] === 'logout') {
      const m = (req.headers.get('cookie') || '')
        .match(/s=([a-f0-9]+)/);

      if (m) {
        await env.DB.prepare(
          'DELETE FROM sessions WHERE token=?1'
        ).bind(await sha(m[1])).run();
      }

      return J({ ok: 1 }, 200, {
        'set-cookie': cookie('', 0)
      });
    }

    // AUTHENTICATION
    const u = await user(req, env);

    if (!u) {
      return J({ error: 'auth' }, 401);
    }

    if (p[0] === 'me') {
      return J(u);
    }

    // WATCH PROGRESS
    if (p[0] === 'progress') {

      if (M === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT movie_key k,watched w,fav f,rating r,note n,watched_at d FROM progress WHERE user_id=?1'
        ).bind(u.id).all();

        return J(results);
      }

      if (M === 'DELETE') {
        await env.DB.prepare(
          'DELETE FROM progress WHERE user_id=?1'
        ).bind(u.id).run();

        return J({ ok: 1 });
      }

      if (M === 'PUT' && p[1]) {
        const b = await req.json();

        await env.DB.prepare(`
          INSERT INTO progress
          VALUES(?1,?2,?3,?4,?5,?6,?7)
          ON CONFLICT(user_id,movie_key)
          DO UPDATE SET
            watched=?3,
            fav=?4,
            rating=?5,
            note=?6,
            watched_at=?7
        `).bind(
          u.id,
          p[1].slice(0, 60),
          b.w ? 1 : 0,
          b.f ? 1 : 0,
          b.r || null,
          String(b.n || '').slice(0, 2000),
          b.d || null
        ).run();

        return J({ ok: 1 });
      }
    }

    // TMDB MOVIES AND POSTERS
    if (p[0] === 'movie') {
      const k = url.searchParams.get('k');
      const q = url.searchParams.get('q');
      const y = url.searchParams.get('y');

      if (!k || !q) {
        return J({ error: 'bad_input' }, 400);
      }

      let cached;

      // READ CACHE
      try {
        const row = await env.DB.prepare(
          'SELECT json,fetched FROM tmdb_cache WHERE movie_key=?1'
        ).bind(k).first();

        if (row) {
          const data = JSON.parse(row.json);

          if (data?.found && data.poster) {
            cached = data;

            if (Date.now() - row.fetched < 604800000) {
              return J(data);
            }
          }
        }
      } catch {
        console.warn('tmdb_cache read failed');
      }

      // TMDB AUTHENTICATION
      const token = String(env.TMDB_TOKEN || '')
        .trim()
        .replace(/^Bearer\s+/i, '')
        .trim();

      if (!token) {
        return J({
          found: false,
          error: 'tmdb_token_missing'
        }, 503);
      }

      const T = async path => {
        const target = new URL(
          'https://api.themoviedb.org/3' + path
        );

        const headers = {
          Accept: 'application/json'
        };

        // SUPPORT BOTH TMDB API KEY AND ACCESS TOKEN
        if (/^[0-9a-f]{32}$/i.test(token)) {
          target.searchParams.set('api_key', token);
        } else {
          headers.Authorization = 'Bearer ' + token;
        }

        let r;

        try {
          r = await fetch(target, {
            headers,
            redirect: 'manual'
          });
        } catch {
          throw { kind: 'tmdb_network' };
        }

        if (!r.ok) {
          const status = r.status;

          const kind = ({
            401: 'tmdb_auth',
            403: 'tmdb_forbidden',
            429: 'tmdb_rate_limit'
          })[status] || 'tmdb_http';

          throw { kind, status };
        }

        try {
          return await r.json();
        } catch {
          throw { kind: 'tmdb_response' };
        }
      };

      try {

        // SEARCH MOVIE
        const s = await T(
          `/search/movie?query=${encodeURIComponent(q)}&include_adult=false`
        );

        const hit =
          s.results.find(m =>
            y &&
            (m.release_date || '').startsWith(y) &&
            m.title.toLowerCase() === q.toLowerCase()
          ) ||
          s.results.find(m =>
            y &&
            (m.release_date || '').startsWith(y)
          ) ||
          (y === 'TBA' ? s.results[0] : null);

        if (!hit) {
          return J({ found: false });
        }

        // MOVIE DETAILS
        const d = await T(
          `/movie/${hit.id}?append_to_response=videos`
        );

        // TRAILER
        const tr = (d.videos?.results || [])
          .filter(v =>
            v.site === 'YouTube' &&
            v.type === 'Trailer'
          )
          .sort((a, b) => b.official - a.official)[0];

        // POSTER AND BACKDROP
        const posterPath = d.poster_path || hit.poster_path;

        const o = {
          found: true,
          id: d.id,
          title: d.title,

          poster: posterPath
            ? 'https://image.tmdb.org/t/p/w500' + posterPath
            : null,

          backdrop: d.backdrop_path
            ? 'https://image.tmdb.org/t/p/w1280' + d.backdrop_path
            : null,

          overview: d.overview,

          rating: d.vote_average
            ? +d.vote_average.toFixed(1)
            : null,

          runtime: d.runtime || null,
          release: d.release_date,
          trailer: tr?.key || null
        };

        // SAVE TO D1 CACHE
        try {
          await env.DB.prepare(`
            INSERT OR REPLACE INTO tmdb_cache
            (movie_key,json,fetched)
            VALUES(?1,?2,?3)
          `).bind(
            k,
            JSON.stringify(o),
            Date.now()
          ).run();

        } catch {
          console.warn('tmdb_cache write failed');
        }

        return J(o);

      } catch (e) {

        if (cached) {
          return J(cached);
        }

        return J({
          found: false,
          error: e?.kind || 'tmdb_response',
          upstream_status: e?.status
        }, e?.status === 429 ? 429 : 502);
      }
    }

    return J({ error: 'not_found' }, 404);

  } catch (e) {
    return J({ error: 'server' }, 500);
  }
}
