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
      'Cache-Control': 'private, no-store',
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
    'SELECT u.id,u.email,u.created FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?1 AND s.exp>?2'
  ).bind(await sha(m[1]), Date.now()).first();
}

async function login(env, id) {
  const t = rnd(32);

  await env.DB.prepare(
    'INSERT INTO sessions VALUES(?1,?2,?3)'
  ).bind(await sha(t), id, Date.now() + 2592e6).run();

  return cookie(t, 2592000);
}

// The session supplies the owner. The random link is only for a signed-in viewer.
const profileSchema = `CREATE TABLE IF NOT EXISTS profiles (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, bio TEXT NOT NULL, avatar TEXT NOT NULL, banner TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 0, link TEXT UNIQUE
)`;
const profileResult = (data,status=200) => J(data,status,{'Cache-Control':'private, no-store',Vary:'Cookie'});
const profileError = (error,status=400) => profileResult({error},status);

function validPicture(s, avatar) {
  if(typeof s!=='string') return false;
  if((avatar ? /^a[1-6]$/ : /^b[1-3]$/).test(s)) return true;
  if(s.length>(avatar ? 140000 : 580000) || !s.startsWith('data:image/jpeg;base64,')) return false;
  try {
    const bytes=atob(s.slice(23));
    const byte=i=>bytes.charCodeAt(i), word=i=>byte(i)*256+byte(i+1);
    if(word(0)!==0xffd8 || word(bytes.length-2)!==0xffd9) return false;
    for(let i=2;i+9<bytes.length && byte(i)===0xff;){
      const marker=byte(i+1),len=word(i+2);
      if(len<2 || i+2+len>bytes.length) break;
      if(marker===0xc0 || marker===0xc2)
        return word(i+5)===(avatar?384:540) && word(i+7)===(avatar?384:1440);
      if(marker===0xda) break;
      i+=2+len;
    }
  } catch {}
  return false;
}

// Friend directory. Only signed-in accounts get a handle. Never use an email to generate it.
const foldName = value => String(value).normalize('NFKC').toLowerCase().trim();
const handleText = value => foldName(value).replace(/^@/,'');
const validHandle = /^[a-z0-9_]{3,24}$/;
const socialSchema = [
  profileSchema,
  `CREATE TABLE IF NOT EXISTS friend_handles(
     user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
     uid TEXT NOT NULL UNIQUE,
     handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
     search_name TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS friendships(
     lo INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     hi INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     sender INTEGER NOT NULL,
     accepted INTEGER NOT NULL DEFAULT 0 CHECK(accepted IN (0,1)),
     changed INTEGER NOT NULL,
     CHECK(lo<hi AND sender IN (lo,hi)),
     PRIMARY KEY(lo,hi)
   )`,
  'CREATE INDEX IF NOT EXISTS friendships_hi ON friendships(hi,accepted)'
];
async function directoryEntry(db,userId){
  const read=()=>db.prepare('SELECT uid,handle FROM friend_handles WHERE user_id=?1').bind(userId).first();
  let current;
  try { current=await read() }
  catch(e) {
    if(!String(e).includes('no such table: friend_handles'))throw e;
    await db.batch(socialSchema.map(s=>db.prepare(s)));
  }
  if(current)return current;
  const old=await db.prepare('SELECT name FROM profiles WHERE user_id=?1').bind(userId).first();
  const name=foldName(old?.name||'WebHead');
  const prefix=name.replace(/[^a-z0-9]/g,'').slice(0,12)||'fan';
  for(let n=0;n<3;n++){
    await db.prepare('INSERT OR IGNORE INTO friend_handles(user_id,uid,handle,search_name) VALUES(?1,?2,?3,?4)')
      .bind(userId,rnd(12),prefix+'_'+rnd(3),name).run();
    const row=await read();
    if(row)return row;
  }
  throw Error('cannot assign handle');
}
const friendCounts=(db,id)=>db.prepare(`
  SELECT COUNT(CASE WHEN accepted=0 AND sender<>?1 THEN 1 END) AS incoming,
         COUNT(CASE WHEN accepted=0 AND sender=?1 THEN 1 END) AS outgoing,
         COUNT(CASE WHEN accepted=1 THEN 1 END) AS friends
    FROM friendships WHERE lo=?1 OR hi=?1
`).bind(id);
const directoryJoin=` FROM friend_handles h
   LEFT JOIN profiles p ON p.user_id=h.user_id
   LEFT JOIN friendships r ON r.lo=MIN(?1,h.user_id) AND r.hi=MAX(?1,h.user_id)
   WHERE h.user_id<>?1 `;
const peopleFields=`h.uid AS id,h.handle,COALESCE(p.name,'WebHead') AS name,COALESCE(p.avatar,'a1') AS ava,
  CASE WHEN r.accepted=1 THEN 'friend' WHEN r.sender=?1 THEN 'out'
       WHEN r.sender IS NOT NULL THEN 'in' ELSE '' END AS relation`;

// Category membership follows the catalog, not the historical movie key prefix.
const PHASE_KEYS=["p1","p2","p3","p4","p5","p6"];
const PHASE_FOR={"p1-0":"p1","p1-1":"p1","p1-2":"p1","p1-3":"p1","p1-4":"p1","p1-5":"p1","p2-6":"p2","p2-7":"p2","p2-8":"p2","p2-9":"p2","p2-10":"p2","p2-11":"p2","p3-12":"p3","p3-13":"p3","p3-14":"p3","p3-15":"p3","p3-16":"p3","p3-17":"p3","p3-18":"p3","p3-19":"p3","p3-20":"p3","p3-21":"p3","p3-22":"p3","p4-23":"p4","p4-24":"p4","p4-25":"p4","p4-26":"p4","p4-27":"p4","p4-28":"p4","p4-29":"p4","p5-30":"p5","p5-31":"p5","p5-32":"p5","p5-33":"p5","p5-34":"p5","p5-35":"p5","p5-36":"p6","up-38":"p6","up-37":"p6"};
const FIXED_IDS={"xmen-70":293660,"xmen-71":383498,"ot-72":9480,"ot-73":9947,"ot-74":1927,"ot-75":7220,"ot-76":13056,"ot-77":1250,"ot-78":71676,"up-39":1003598,"up-79":1293690,"up-80":1738010,"up-81":1386618};
// Runtime fallback from this watchlist’s own movie cache. Prefer current metadata.
const MOVIE_MINUTES={"p1-0":126,"p1-1":114,"p1-2":124,"p1-3":115,"p1-4":124,"p1-5":143,"p2-6":130,"p2-7":112,"p2-8":136,"p2-9":121,"p2-10":141,"p2-11":117,"p3-12":147,"p3-13":115,"p3-14":137,"p3-15":133,"p3-16":131,"p3-17":135,"p3-18":149,"p3-19":119,"p3-20":124,"p3-21":181,"p3-22":129,"p4-23":134,"p4-24":132,"p4-25":156,"p4-26":148,"p4-27":126,"p4-28":119,"p4-29":162,"p5-30":125,"p5-31":150,"p5-32":105,"p5-33":128,"p5-34":119,"p5-35":127,"p5-36":115,"up-38":145,"up-37":152,"up-39":0,"up-79":0,"up-80":0,"up-81":0,"sp-40":55,"sp-41":45,"ot-62":121,"ot-63":127,"ot-64":139,"ot-65":136,"ot-66":141,"sony-42":112,"sony-43":97,"sony-44":105,"sony-45":117,"sony-46":127,"sony-47":109,"xmen-48":104,"xmen-49":133,"xmen-50":104,"xmen-51":107,"xmen-52":132,"xmen-53":126,"xmen-54":132,"xmen-70":108,"xmen-55":144,"xmen-56":137,"xmen-71":120,"xmen-57":114,"xmen-58":94,"ot-59":121,"ot-60":117,"ot-72":103,"ot-74":138,"ot-75":124,"ot-61":113,"ot-73":97,"ot-67":125,"ot-77":114,"ot-68":92,"ot-76":102,"ot-78":96,"ot-69":100};
// Both the account and accepted-friend views use the same definitions.
// Only statistics, never the watched titles or personal notes, leave the friends API.
function watchTotals(rows){
  const fresh=()=>({watched:0,minutes:0,unknown:0});
  const summary={...fresh(),phases:Object.fromEntries(PHASE_KEYS.map(c=>[c,fresh()]))};
  for(const {k,runtime,tmdb} of rows){
    if(!Object.hasOwn(MOVIE_MINUTES,k))continue;
    const valid=!FIXED_IDS[k] || tmdb===FIXED_IDS[k];
    const mins=valid&&Number.isSafeInteger(runtime)&&runtime>0?runtime:MOVIE_MINUTES[k];
    const phase=summary.phases[PHASE_FOR[k]];
    for(const entry of phase?[summary,phase]:[summary]){
      entry.watched++;
      if(mins)entry.minutes+=mins;
      else entry.unknown++;
    }
  }
  return summary;
}

// Require an accepted pair in the same read as the watching totals.
// A left join produces a zero summary for a friend with no watched films.
function friendWatchQuery(db,viewer,uid){
  return db.prepare(`SELECT p.movie_key AS k,
    CASE WHEN json_valid(c.json) THEN json_extract(c.json,'$.runtime') END AS runtime,
    CASE WHEN json_valid(c.json) THEN json_extract(c.json,'$.id') END AS tmdb
    FROM friend_handles h
    JOIN friendships f ON f.lo=MIN(?1,h.user_id) AND f.hi=MAX(?1,h.user_id) AND f.accepted=1
    LEFT JOIN progress p ON p.user_id=h.user_id AND p.watched=1
      AND p.movie_key IN (SELECT key FROM json_each(?3))
    LEFT JOIN tmdb_cache c ON c.movie_key=p.movie_key
    WHERE h.uid=?2 AND h.user_id<>?1`)
    .bind(viewer,uid,JSON.stringify(MOVIE_MINUTES));
}
function friendTotals(rows){
  return rows.length?{summary:watchTotals(rows)}:{};
}

async function friendAPI(req,url,db,user){
  const self=user.id,params=url.searchParams;
  if(req.method!=='GET'&&req.method!=='POST')return profileError('method',405);
  const own=await directoryEntry(db,self);
  if(req.method==='POST'){
    if(req.headers.get('origin') && req.headers.get('origin')!==url.origin)return profileError('origin',403);
    if(req.headers.get('content-type')?.split(';')[0]!=='application/json')return profileError('json',415);
    if(Number(req.headers.get('content-length'))>1024)return profileError('bad_input',413);
    let b;
    try{
      const reader=req.body.getReader(),dec=new TextDecoder();
      let raw='',size=0;
      for(;;){
        const {done,value}=await reader.read();
        if(done)break;
        size+=value.length;
        if(size>1024){await reader.cancel();return profileError('bad_input',413)}
        raw+=dec.decode(value,{stream:true});
      }
      b=JSON.parse(raw+dec.decode())
    }catch{return profileError('bad_input')}
    if(b?.owner!==own.uid)return profileError('account_changed',409);
    if(typeof b.target!=='string'||!/^[a-f0-9]{24}$/.test(b.target)||b.target===own.uid)return profileError('bad_target');
    const peer=await db.prepare('SELECT user_id FROM friend_handles WHERE uid=?1').bind(b.target).first();
    if(!peer)return profileError('not_found',404);
    const lo=Math.min(self,peer.user_id),hi=Math.max(self,peer.user_id);
    // One unordered pair prevents duplicate or crossed invitations even on simultaneous clicks.
    let stmt;
    switch(b.action){
      case 'send':
        stmt=db.prepare('INSERT INTO friendships(lo,hi,sender,changed) VALUES(?1,?2,?3,?4) ON CONFLICT(lo,hi) DO NOTHING')
          .bind(lo,hi,self,Date.now());break;
      case 'accept':
        stmt=db.prepare('UPDATE friendships SET accepted=1,changed=?4 WHERE lo=?1 AND hi=?2 AND sender=?3 AND accepted=0')
          .bind(lo,hi,peer.user_id,Date.now());break;
      case 'decline':case 'cancel':
        stmt=db.prepare('DELETE FROM friendships WHERE lo=?1 AND hi=?2 AND sender=?3 AND accepted=0')
          .bind(lo,hi,b.action==='cancel'?self:peer.user_id);break;
      case 'remove':
        stmt=db.prepare('DELETE FROM friendships WHERE lo=?1 AND hi=?2 AND accepted=1').bind(lo,hi);break;
      default:return profileError('bad_input');
    }
    const [result,summary]=await db.batch([stmt,friendCounts(db,self)]);
    if(!result.meta.changes)return profileError('friend_changed',409);
    return profileResult({ok:true,counts:summary.results[0]});
  }
  if(params.has('person')){
    const uid=params.get('person');
    if(!/^[a-f0-9]{24}$/.test(uid))return profileError('bad_input');
    // Until acceptance, disclose only movies that both people have already marked as favorites.
    const [person,films,report]=await db.batch([
      db.prepare('SELECT '+peopleFields+",COALESCE(p.bio,'') AS bio,COALESCE(p.banner,'b1') AS art"+
        directoryJoin+' AND h.uid=?2').bind(self,uid),
      db.prepare(`SELECT fav.movie_key AS k FROM friend_handles h
       JOIN progress fav ON h.user_id=fav.user_id AND fav.fav=1
       WHERE h.uid=?2 AND h.user_id<>?1 AND (
        EXISTS(SELECT 1 FROM friendships WHERE lo=MIN(h.user_id,?1) AND hi=MAX(h.user_id,?1) AND accepted=1)
        OR EXISTS(SELECT 1 FROM progress own WHERE own.user_id=?1 AND own.fav=1 AND own.movie_key=fav.movie_key)
       ) LIMIT 256`).bind(self,uid),
      friendWatchQuery(db,self,uid)
    ]);
    if(!person.results.length)return profileError('not_found',404);
    return profileResult({owner:own.uid,person:{...person.results[0],f:films.results.map(x=>x.k),...(person.results[0].relation==='friend'?friendTotals(report.results):{})}});
  }
  if(params.get('view')==='counts'){
    return profileResult({...own,counts:await friendCounts(db,self).first()});
  }
  const q=handleText(params.get('q')||'').slice(0,60);
  const offset=Number(params.get('offset')||0);
  if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)return profileError('bad_input');
  let where,sort,bind=[self];
  if(q){
    where='(instr(h.handle,?2)>0 OR instr(h.search_name,?2)>0)';
    sort='(h.handle=?2) DESC,(h.search_name=?2) DESC,h.handle';
    bind.push(q);
  }else{
    switch(params.get('view')||'find'){
      case 'mine':where='r.accepted=1';sort='r.changed DESC,h.handle';break;
      case 'invites':where='r.accepted=0';sort='(r.sender<>?1) DESC,r.changed DESC,h.handle';break;
      case 'find':where='(r.sender IS NULL OR (r.sender=?1 AND r.accepted=0))';sort='(r.sender IS NULL) DESC,h.handle';break;
      default:return profileError('bad_view');
    }
  }
  bind.push(offset);
  const [people,summary]=await db.batch([
    db.prepare('SELECT '+peopleFields+directoryJoin+' AND '+where+' ORDER BY '+sort+' LIMIT 13 OFFSET ?'+bind.length).bind(...bind),
    friendCounts(db,self)
  ]);
  return profileResult({...own,counts:summary.results[0],more:people.results.length>12,people:people.results.slice(0,12)});
}


async function handleProfile(req,url,db,u) {
  const method=req.method;
  if(!['GET','POST','PUT'].includes(method))return profileError('method',405);
  const fields='name,bio,avatar,banner';
  const empty={name:'WebHead',bio:'',avatar:'a1',banner:'b1',revision:0,link:null};
  // Existing projects do not need to re-import the watchlist schema.
  const read=()=>db.prepare('SELECT '+fields+',revision,link FROM profiles WHERE user_id=?1').bind(u.id).first();
  let current;
  try { current=await read(); }
  catch(e) {
    if(!String(e).includes('no such table: profiles')) throw e;
    await db.prepare(profileSchema).run();
    current=await read();
  }
  const identity=await directoryEntry(db,u.id);
  if(url.searchParams.has('id')){
    const id=url.searchParams.get('id');
    if(method!=='GET'||!/^[a-f0-9]{32}$/.test(id))return profileError('not_found',404);
    const friend=await db.prepare('SELECT '+fields+',h.handle,h.uid FROM profiles p LEFT JOIN friend_handles h ON h.user_id=p.user_id WHERE p.link=?1').bind(id).first();
    if(!friend)return profileError('not_found',404);
    const {results}=await db.prepare(`SELECT p.movie_key AS k FROM progress p
        JOIN profiles f ON p.user_id=f.user_id WHERE f.link=?1 AND p.fav=1`).bind(id).all();
    const stats=friend.uid?friendTotals((await friendWatchQuery(db,u.id,friend.uid).all()).results):{};
    return profileResult({...friend,favorites:results.map(r=>r.k),...stats});
  }
  
  const owner=record=>profileResult({...record,...identity,joined:u.created,owner:u.id});
  if(method==='GET')return owner(current||empty);
  if(req.headers.get('origin') && req.headers.get('origin')!==url.origin)return profileError('origin',403);
  if(req.headers.get('content-type')?.split(';')[0]!=='application/json')return profileError('json',415);
  if(Number(req.headers.get('content-length'))>730000)return profileError('too_large',413);
  let b;
  try{
    const reader=req.body.getReader(),dec=new TextDecoder();
    let raw='',size=0;
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.length;
      if(size>730000){await reader.cancel();return profileError('too_large',413)}
      raw+=dec.decode(value,{stream:true});
    }
    b=JSON.parse(raw+dec.decode());
  }catch{return profileError('bad_input')}
  if(b?.owner!==u.id)return profileError('account_changed',409);
  if(method==='POST'){
    // Create a link only when its owner explicitly clicks Copy link.
    await db.prepare(`INSERT INTO profiles(user_id,name,bio,avatar,banner,link)
      VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(user_id) DO UPDATE SET link=COALESCE(profiles.link,excluded.link)`)
      .bind(u.id,empty.name,empty.bio,empty.avatar,empty.banner,rnd(16)).run();
    return profileResult({link:(await read()).link});
  }
  if(typeof b.name!=='string'||!b.name.trim()||b.name.length>36||/[\x00-\x1f]/.test(b.name)||
     typeof b.bio!=='string'||b.bio.length>160||!validPicture(b.avatar,true)||!validPicture(b.banner,false))
    return profileError('bad_input');
  if(b.revision!==(current?.revision||0))return profileError('stale',409);
  const handle=b.handle===undefined?identity.handle:handleText(b.handle);
  if((b.handle!==undefined&&typeof b.handle!=='string')||!validHandle.test(handle))return profileError('bad_handle');
  // The handle and the profile change together. A duplicate handle rolls back both statements.
  const updateHandle=db.prepare(`UPDATE friend_handles SET handle=?2,search_name=?3 WHERE user_id=?1
      AND COALESCE((SELECT revision FROM profiles WHERE user_id=?1),0)=?4`)
    .bind(u.id,handle,foldName(b.name),b.revision);
  const writeProfile=db.prepare(`INSERT INTO profiles(user_id,name,bio,avatar,banner,revision)
    VALUES(?1,?2,?3,?4,?5,1) ON CONFLICT(user_id) DO UPDATE SET
    name=excluded.name,bio=excluded.bio,avatar=excluded.avatar,banner=excluded.banner,
    revision=profiles.revision+1 WHERE profiles.revision=?6`)
    .bind(u.id,b.name.trim(),b.bio.trim(),b.avatar,b.banner,b.revision);
  let result;
  try { [,result]=await db.batch([updateHandle,writeProfile]); }
  catch(e) {
    if(String(e).includes('UNIQUE constraint failed: friend_handles.handle'))return profileError('handle_taken',409);
    throw e;
  }
  identity.handle=handle;
  if(!result.meta.changes)return profileError('stale',409);
  return owner(await read());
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

    if (p[0] === 'friends') return await friendAPI(req,url,env.DB,u);
    if (p[0] === 'profile') return await handleProfile(req,url,env.DB,u);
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
      const token = String(env.TMDB_TOKEN || env.TMDB_API_KEY || '')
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
