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
const PACKS = {"marvel":{"phases":["p1","p2","p3","p4","p5","p6"],"forKey":{"p1-0":"p1","p1-1":"p1","p1-2":"p1","p1-3":"p1","p1-4":"p1","p1-5":"p1","p2-6":"p2","p2-7":"p2","p2-8":"p2","p2-9":"p2","p2-10":"p2","p2-11":"p2","p3-12":"p3","p3-13":"p3","p3-14":"p3","p3-15":"p3","p3-16":"p3","p3-17":"p3","p3-18":"p3","p3-19":"p3","p3-20":"p3","p3-21":"p3","p3-22":"p3","p4-23":"p4","p4-24":"p4","p4-25":"p4","p4-26":"p4","p4-27":"p4","p4-28":"p4","p4-29":"p4","p5-30":"p5","p5-31":"p5","p5-32":"p5","p5-33":"p5","p5-34":"p5","p5-35":"p5","p5-36":"p6","up-38":"p6","up-37":"p6"},"minutes":{"p1-0":126,"p1-1":114,"p1-2":124,"p1-3":115,"p1-4":124,"p1-5":143,"p2-6":130,"p2-7":112,"p2-8":136,"p2-9":121,"p2-10":141,"p2-11":117,"p3-12":147,"p3-13":115,"p3-14":137,"p3-15":133,"p3-16":131,"p3-17":135,"p3-18":149,"p3-19":119,"p3-20":124,"p3-21":181,"p3-22":129,"p4-23":134,"p4-24":132,"p4-25":156,"p4-26":148,"p4-27":126,"p4-28":119,"p4-29":162,"p5-30":125,"p5-31":150,"p5-32":105,"p5-33":128,"p5-34":119,"p5-35":127,"p5-36":115,"up-38":145,"up-37":152,"up-39":0,"up-79":0,"up-80":0,"up-81":0,"sp-40":55,"sp-41":45,"ot-62":121,"ot-63":127,"ot-64":139,"ot-65":136,"ot-66":141,"sony-42":112,"sony-43":97,"sony-44":105,"sony-45":117,"sony-46":127,"sony-47":109,"xmen-48":104,"xmen-49":133,"xmen-50":104,"xmen-51":107,"xmen-52":132,"xmen-53":126,"xmen-54":132,"xmen-70":108,"xmen-55":144,"xmen-56":137,"xmen-71":120,"xmen-57":114,"xmen-58":94,"ot-59":121,"ot-60":117,"ot-72":103,"ot-74":138,"ot-75":124,"ot-61":113,"ot-73":97,"ot-67":125,"ot-77":114,"ot-68":92,"ot-76":102,"ot-78":96,"ot-69":100}},"power-rangers":{"phases":["zordon","post","disney","neo","hasbro"],"forKey":{"pr-mm1":"zordon","pr-mm2":"zordon","pr-9070":"zordon","pr-mm3":"zordon","pr-alien":"zordon","pr-zeo":"zordon","pr-6499":"zordon","pr-turbo":"zordon","pr-space":"zordon","pr-galaxy":"post","pr-lightspeed":"post","pr-time":"post","pr-wild":"post","pr-ninja-storm":"disney","pr-thunder":"disney","pr-spd":"disney","pr-mystic":"disney","pr-overdrive":"disney","pr-jungle":"disney","pr-rpm":"disney","pr-samurai":"neo","pr-clash":"neo","pr-super-samurai":"neo","pr-megaforce":"neo","pr-super-mega":"neo","pr-charge":"neo","pr-super-charge":"neo","pr-305470":"neo","pr-steel":"neo","pr-super-steel":"neo","pr-beast1":"hasbro","pr-beast2":"hasbro","pr-dino1":"hasbro","pr-dino2":"hasbro","pr-once":"hasbro","pr-cosmic":"hasbro"},"minutes":{"pr-mm1":1320,"pr-mm2":1144,"pr-9070":95,"pr-mm3":726,"pr-alien":220,"pr-zeo":1100,"pr-6499":99,"pr-turbo":990,"pr-space":946,"pr-galaxy":990,"pr-lightspeed":880,"pr-time":880,"pr-wild":880,"pr-ninja-storm":836,"pr-thunder":836,"pr-spd":836,"pr-mystic":704,"pr-overdrive":704,"pr-jungle":704,"pr-rpm":704,"pr-samurai":484,"pr-clash":45,"pr-super-samurai":484,"pr-megaforce":484,"pr-super-mega":440,"pr-charge":484,"pr-super-charge":484,"pr-305470":124,"pr-steel":484,"pr-super-steel":484,"pr-beast1":484,"pr-beast2":484,"pr-dino1":484,"pr-dino2":484,"pr-once":56,"pr-cosmic":220}},"harry-potter":{"phases":["hp1","hp2","hptv"],"forKey":{"hp-671":"hp1","hp-672":"hp1","hp-673":"hp1","hp-674":"hp1","hp-675":"hp2","hp-767":"hp2","hp-12444":"hp2","hp-12445":"hp2","hp-hbo":"hptv"},"minutes":{"hp-671":152,"hp-672":161,"hp-673":142,"hp-674":157,"hp-675":138,"hp-767":153,"hp-12444":146,"hp-12445":130,"hp-hbo":125}}};
const FIXED_IDS = {"xmen-70":293660,"xmen-71":383498,"ot-72":9480,"ot-73":9947,"ot-74":1927,"ot-75":7220,"ot-76":13056,"ot-77":1250,"ot-78":71676,"up-39":1003598,"up-79":1293690,"up-80":1738010,"up-81":1386618,"pr-9070":9070,"pr-6499":6499,"pr-305470":305470,"hp-671":671,"hp-672":672,"hp-673":673,"hp-674":674,"hp-675":675,"hp-767":767,"hp-12444":12444,"hp-12445":12445};
const MOVIE_MINUTES = Object.assign({},...Object.values(PACKS).map(pack=>pack.minutes));
const EPISODES={"pr-mm1":60,"pr-mm2":52,"pr-mm3":33,"pr-alien":10,"pr-zeo":50,"pr-turbo":45,"pr-space":43,"pr-galaxy":45,"pr-lightspeed":40,"pr-time":40,"pr-wild":40,"pr-ninja-storm":38,"pr-thunder":38,"pr-spd":38,"pr-mystic":32,"pr-overdrive":32,"pr-jungle":32,"pr-rpm":32,"pr-samurai":22,"pr-super-samurai":22,"pr-megaforce":22,"pr-super-mega":20,"pr-charge":22,"pr-super-charge":22,"pr-steel":22,"pr-super-steel":22,"pr-beast1":22,"pr-beast2":22,"pr-dino1":22,"pr-dino2":22,"pr-cosmic":10,"hp-hbo":8};
// The series shares the same position tracking as Power Rangers.
// Keep per-episode annotations private inside this title's progress row.
const hpRelease=[Date.UTC(2026,11,25,8),Date.UTC(2026,11,25,8),...Array.from({length:6},(_,i)=>Date.UTC(2027,0,4+7*i,1))];
const hpMinutes=[62,63];
function hpNotes(b,picks){
 const info=hpRelease.map((_,j)=>{
   const a=b.info?.[j]||{};
   const viewed=picks.includes(j+1);
   return {f:a.f?1:0,r:viewed&&Number.isInteger(a.r)&&a.r>=1&&a.r<=10?a.r:null,
     n:String(a.n||'').slice(0,2000),d:viewed&&/^\d{4}-\d{2}-\d{2}$/.test(a.d)?a.d:null};
 });
 return JSON.stringify({note:String(b.n||'').slice(0,2000),info});
}
const forCollection = url => {
  const name=url.searchParams.get('series')??'marvel';
  return Object.hasOwn(PACKS,name)?PACKS[name]:null;
};
// Only aggregate viewing information is returned to an accepted friend.

function watchTotals(rows,scope){
  const {phases:PHASE_KEYS,forKey:PHASE_FOR,minutes:MOVIE_MINUTES}=scope;
  const fresh=()=>({watched:0,minutes:0,unknown:0});
  const summary={...fresh(),phases:Object.fromEntries(PHASE_KEYS.map(c=>[c,fresh()]))};
  for(const {k,runtime,tmdb,partial,positions} of rows){
    if(!Object.hasOwn(MOVIE_MINUTES,k))continue;
    const valid=!EPISODES[k] && (!FIXED_IDS[k] || tmdb===FIXED_IDS[k]);
    const mins=valid&&Number.isSafeInteger(runtime)&&runtime>0?runtime:MOVIE_MINUTES[k];
    const phase=summary.phases[PHASE_FOR[k]];
    for(const entry of phase?[summary,phase]:[summary]){
      if(partial===-1)continue;
      if(partial>0 && EPISODES[k]){entry.minutes+=k==='hp-hbo'
          ? JSON.parse(positions||'[]').reduce((n,i)=>n+(hpMinutes[i-1]||0),0)
          : 22*Math.min(EPISODES[k],partial);
        entry.portion=(entry.portion||0)+Math.min(1,partial/EPISODES[k]);continue}
      entry.watched++;
      if(mins)entry.minutes+=mins;
      else entry.unknown++;
    }
  }
  return summary;
}

// Require an accepted pair in the same read as the watching totals.
// A left join produces a zero summary for a friend with no watched films.
function friendWatchQuery(db,viewer,uid,scope){
  return db.prepare(`SELECT p.movie_key AS k, CASE WHEN p.watched=1 THEN 0 ELSE COALESCE(ep.completed,-1) END AS partial, x.picks AS positions,
    CASE WHEN json_valid(c.json) THEN json_extract(c.json,'$.runtime') END AS runtime,
    CASE WHEN json_valid(c.json) THEN json_extract(c.json,'$.id') END AS tmdb
    FROM friend_handles h
    JOIN friendships f ON f.lo=MIN(?1,h.user_id) AND f.hi=MAX(?1,h.user_id) AND f.accepted=1
    LEFT JOIN progress p ON p.user_id=h.user_id
      AND p.movie_key IN (SELECT key FROM json_each(?3))
    LEFT JOIN pr_episodes ep ON ep.user_id=h.user_id AND ep.movie_key=p.movie_key
    LEFT JOIN pr_episode_picks x ON x.user_id=h.user_id AND x.movie_key=p.movie_key
    LEFT JOIN tmdb_cache c ON c.movie_key=p.movie_key
    WHERE h.uid=?2 AND h.user_id<>?1`)
    .bind(viewer,uid,JSON.stringify(scope.minutes));
}
function friendTotals(rows,scope){
  return rows.length?{summary:watchTotals(rows,scope)}:{};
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
    const scope=forCollection(url);
    if(!scope)return profileError('bad_collection');
    const uid=params.get('person');
    if(!/^[a-f0-9]{24}$/.test(uid))return profileError('bad_input');
    // Until acceptance, disclose only movies that both people have already marked as favorites.
    const [person,films,report]=await db.batch([
      db.prepare('SELECT '+peopleFields+",COALESCE(p.bio,'') AS bio,COALESCE(p.banner,'b1') AS art"+
        directoryJoin+' AND h.uid=?2').bind(self,uid),
      db.prepare(`SELECT fav.movie_key AS k FROM friend_handles h
       JOIN progress fav ON h.user_id=fav.user_id AND fav.fav=1
       WHERE h.uid=?2 AND h.user_id<>?1 AND fav.movie_key IN (SELECT key FROM json_each(?3)) AND (
        EXISTS(SELECT 1 FROM friendships WHERE lo=MIN(h.user_id,?1) AND hi=MAX(h.user_id,?1) AND accepted=1)
        OR EXISTS(SELECT 1 FROM progress own WHERE own.user_id=?1 AND own.fav=1 AND own.movie_key=fav.movie_key)
       ) LIMIT 256`).bind(self,uid,JSON.stringify(scope.minutes)),
      friendWatchQuery(db,self,uid,scope)
    ]);
    if(!person.results.length)return profileError('not_found',404);
    return profileResult({owner:own.uid,person:{...person.results[0],f:films.results.map(x=>x.k),...(person.results[0].relation==='friend'?friendTotals(report.results,scope):{})}});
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
    const scope=forCollection(url);
    if(!scope)return profileError('bad_collection');
    const id=url.searchParams.get('id');
    if(method!=='GET'||!/^[a-f0-9]{32}$/.test(id))return profileError('not_found',404);
    const friend=await db.prepare('SELECT '+fields+',h.handle,h.uid FROM profiles p LEFT JOIN friend_handles h ON h.user_id=p.user_id WHERE p.link=?1').bind(id).first();
    if(!friend)return profileError('not_found',404);
    const {results}=await db.prepare(`SELECT p.movie_key AS k FROM progress p
        JOIN profiles f ON p.user_id=f.user_id WHERE f.link=?1 AND p.fav=1 AND p.movie_key IN (SELECT key FROM json_each(?2))`).bind(id,JSON.stringify(scope.minutes)).all();
    const stats=friend.uid?friendTotals((await friendWatchQuery(db,u.id,friend.uid,scope).all()).results,scope):{};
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

const episodeSchema = `CREATE TABLE IF NOT EXISTS pr_episodes (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 movie_key TEXT NOT NULL, completed INTEGER NOT NULL CHECK(completed>0 AND completed<=60),
 PRIMARY KEY(user_id,movie_key)
)`;
const preparedDatabases = new WeakSet();
async function ensureEpisodes(db){
 if(preparedDatabases.has(db))return;
 await db.batch([db.prepare(episodeSchema),db.prepare(`CREATE TABLE IF NOT EXISTS pr_episode_picks (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 movie_key TEXT NOT NULL, picks TEXT NOT NULL,
 PRIMARY KEY(user_id,movie_key)
 )`)]);
 preparedDatabases.add(db);
}

// Private one-to-one messages. User identity always comes from the session.
// Store stable catalog keys, never image URLs or copies of a user's watch progress.
const chatDDL=[
  `CREATE TABLE IF NOT EXISTS wl_messages(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lo INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hi INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender INTEGER NOT NULL,
    nonce TEXT NOT NULL,
    body TEXT NOT NULL CHECK(length(body)<=2000),
    title_key TEXT, episode INTEGER, sent_at INTEGER NOT NULL,
    heart_lo INTEGER NOT NULL DEFAULT 0, heart_hi INTEGER NOT NULL DEFAULT 0,
    UNIQUE(sender,nonce), CHECK(lo<hi AND sender IN (lo,hi))
  )`,
  'CREATE INDEX IF NOT EXISTS wl_messages_thread ON wl_messages(lo,hi,id)',
  'CREATE INDEX IF NOT EXISTS wl_messages_rate ON wl_messages(sender,sent_at)',
  `CREATE TABLE IF NOT EXISTS wl_chat_views(
    viewer INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    seen INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 0,
    typing INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(viewer,peer), CHECK(viewer<>peer)
  )`
];
const chatReady=new WeakMap();
async function ensureChat(db){
  let ready=chatReady.get(db);
  if(!ready){
    ready=db.prepare('SELECT 1 FROM wl_chat_views,wl_messages,wl_chat_devices LIMIT 0').all().catch(e=>{
      if(!String(e).includes('no such table'))throw e;
      return db.batch([...chatDDL,...deviceDDL].map(s=>db.prepare(s)));
    });
    chatReady.set(db,ready);
    ready.catch(()=>chatReady.delete(db));
  }
  await ready;
}
const isUid=x=>typeof x==='string'&&/^[a-f0-9]{24}$/.test(x);
const chatNumber=x=>Number.isSafeInteger(x)&&x>=0;
const allowedPair='EXISTS(SELECT 1 FROM friendships WHERE lo=?1 AND hi=?2 AND accepted=1)';
const chatDirectory=` FROM friendships f
 JOIN friend_handles h ON h.user_id=CASE WHEN f.lo=?1 THEN f.hi ELSE f.lo END
 LEFT JOIN profiles p ON p.user_id=h.user_id `;
const chatWhere=' WHERE (f.lo=?1 OR f.hi=?1) AND f.accepted=1 ';
// Device subscriptions belong to a login session. Never send message bodies or names to a lock screen.
const deviceDDL=[
 'CREATE TABLE IF NOT EXISTS wl_push_signing (id INTEGER PRIMARY KEY CHECK(id=1), pub TEXT NOT NULL, priv TEXT NOT NULL)',
 `CREATE TABLE IF NOT EXISTS wl_chat_devices(
  session_token TEXT PRIMARY KEY REFERENCES sessions(token) ON DELETE CASCADE,
  endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
  lang TEXT NOT NULL, typing INTEGER NOT NULL DEFAULT 0, last_typing INTEGER NOT NULL DEFAULT 0
 )`
];
async function signingKeys(db){
 const get=()=>db.prepare('SELECT pub,priv FROM wl_push_signing WHERE id=1').first();
 let keys;
 try{keys=await get()}
 catch(e){
  if(!String(e).includes('no such table'))throw e;
  await db.batch(deviceDDL.map(sql=>db.prepare(sql)));
 }
 if(keys)return keys;
 // Generated once inside the Worker. Only the public key is sent to browsers.
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const raw=await crypto.subtle.exportKey('raw',pair.publicKey);
 const pub=btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const priv=(await crypto.subtle.exportKey('jwk',pair.privateKey)).d;
 await db.prepare('INSERT OR IGNORE INTO wl_push_signing(id,pub,priv) VALUES(1,?1,?2)').bind(pub,priv).run();
 return get();
}
function pushDestination(value){
 if(typeof value!=='string'||value.length>3072)return false;
 try{
  const u=new URL(value);
  if(u.protocol!=='https:'||u.port||u.username||u.password||u.hash||u.pathname.length<2)return false;
  const h=u.hostname;
  return h==='web.push.apple.com'||h.endsWith('.push.apple.com')||
    (h==='fcm.googleapis.com'&&/^\/(fcm\/send|wp)\//.test(u.pathname))||
    h==='updates.push.services.mozilla.com'||h.endsWith('.notify.windows.com');
 }catch{return false}
}
async function deviceAPI(req,db,u,b){
 const sid=await sha(req.headers.get('cookie').match(/(?:^|; )s=([a-f0-9]+)/)[1]);
 const keys=await signingKeys(db);
 if(req.method==='GET'){
  const d=await db.prepare('SELECT endpoint,typing FROM wl_chat_devices WHERE session_token=?1').bind(sid).first();
  return profileResult({publicKey:keys.pub,device:d?await sha(d.endpoint):null,typing:!!d?.typing});
 }
 if(b.action==='disable'){
  await db.prepare('DELETE FROM wl_chat_devices WHERE session_token=?1').bind(sid).run();
  return profileResult({ok:true});
 }
 if(b.action==='test'){
  // Only test an existing subscription for this device and this login. The
  // client cannot choose a recipient, payload or arbitrary delivery URL.
  const d=await db.prepare('SELECT * FROM wl_chat_devices WHERE session_token=?1').bind(sid).first();
  if(!d||d.endpoint!==b.endpoint)return profileError('device_missing',409);
  const now=Date.now();
  const [,limit]=await db.batch([
   db.prepare(`CREATE TABLE IF NOT EXISTS wl_push_tests(
    sid TEXT PRIMARY KEY REFERENCES sessions(token) ON DELETE CASCADE,
    last_test INTEGER NOT NULL)`),
   db.prepare(`INSERT INTO wl_push_tests(sid,last_test) VALUES(?1,?2)
    ON CONFLICT(sid) DO UPDATE SET last_test=excluded.last_test WHERE last_test<?3`)
    .bind(sid,now,now-15000)
  ]);
  if(!limit.meta.changes)return profileError('slow_down',429);
  try{
   const status=await deliverPush(db,keys,d,'test');
   if(status===404||status===410)return profileError('device_missing',409);
   if(status<200||status>=300)return profileError('push_refused',502);
   return profileResult({accepted:true});
  }catch{return profileError('push_unavailable',503)}
 }
 const sub=b.subscription;
 if(b.action!=='enable'||b.publicKey!==keys.pub||!pushDestination(sub?.endpoint)||
   typeof sub.keys?.p256dh!=='string'||!/^[A-Za-z0-9_-]{87}=?$/.test(sub.keys.p256dh)||
   typeof sub.keys.auth!=='string'||!/^[A-Za-z0-9_-]{22}={0,2}$/.test(sub.keys.auth)||
   typeof b.typing!=='boolean'||!['bg','en'].includes(b.lang))return profileError('bad_device',400);
 const rows=await db.batch([
  db.prepare('DELETE FROM wl_chat_devices WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE token=session_token AND exp>?1)').bind(Date.now()),
  db.prepare(`INSERT OR REPLACE INTO wl_chat_devices(session_token,endpoint,p256dh,auth,lang,typing)
    SELECT token,?1,?2,?3,?4,?5 FROM sessions WHERE token=?6 AND user_id=?7 AND exp>?8`)
   .bind(sub.endpoint,sub.keys.p256dh,sub.keys.auth,b.lang,Number(b.typing),sid,u.id,Date.now())
 ]);
 return rows[1].meta.changes?profileResult({ok:true}):profileError('auth',401);
}
async function notifyDevices(db,from,to,kind,messageId=0){
 const now=Date.now(),typing=kind==='typing';
 // Recheck the relationship and live session before each fan-out. A typing alert
 // is optional, limited to once per 90 seconds per device, and expires quickly.
 const {results}=await db.prepare(`SELECT d.*,h.uid FROM wl_chat_devices d
  JOIN sessions s ON s.token=d.session_token AND s.user_id=?1 AND s.exp>?3
  JOIN friend_handles h ON h.user_id=?2
  JOIN friendships f ON f.lo=min(?1,?2) AND f.hi=max(?1,?2) AND f.accepted=1
  LEFT JOIN wl_chat_views r ON r.viewer=?1 AND r.peer=?2
  WHERE (?4=0 OR (d.typing=1 AND d.last_typing<?5))
    AND (?6=0 OR coalesce(r.seen,0)<?6)
  ORDER BY s.exp DESC LIMIT 8`).bind(to,from,now,Number(typing),now-90000,messageId).all();
 if(!results.length)return;
 const key=await signingKeys(db);
 const deliveries=await Promise.allSettled(results.map(async d=>{
  if(typing){
   const mark=await db.prepare('UPDATE wl_chat_devices SET last_typing=?1 WHERE session_token=?2 AND typing=1 AND last_typing<?3')
    .bind(now,d.session_token,now-90000).run();
   if(!mark.meta.changes)return;
  }
  return deliverPush(db,key,d,kind);
 }));
 if(deliveries.some(r=>r.status==='rejected'))console.warn('Watchlist push delivery failed');
}
async function deliverPush(db,key,d,kind){
 if(!pushDestination(d.endpoint))throw new Error('device');
 const typing=kind==='typing',test=kind==='test';
 const vapid={subject:'https://github.com/Dinozavur/marvel-watchlist_v2',publicKey:key.pub,privateKey:key.priv};
 const sub={endpoint:d.endpoint,keys:{p256dh:d.p256dh,auth:d.auth}};
 const payload=await WebPush.buildPushPayload({
  data:{kind,peer:test?'':d.uid,lang:d.lang},
  options:{ttl:test?60:typing?8:3600,urgency:typing?'normal':'high',topic:test?'watchlist-test':d.uid}
 },sub,vapid);
 // Workers supports manual or follow. Keep signed requests on the validated origin.
 const response=await fetch(d.endpoint,{...payload,redirect:'manual',signal:AbortSignal.timeout(8000)});
 if(response.status===410||response.status===404){
  await db.prepare('DELETE FROM wl_chat_devices WHERE session_token=?1 AND endpoint=?2').bind(d.session_token,d.endpoint).run();
 }else if(!response.ok)console.warn('Watchlist push status',response.status);
 await response.body?.cancel();
 return response.status;
}
function notifyLater(ctx,db,from,to,kind,messageId){
 // No hard dependency on push. Old accounts work before anyone has enabled it.
 const work=notifyDevices(db,from,to,kind,messageId).catch(err=>{
  if(!String(err).includes('no such table: wl_chat_devices'))console.warn('Watchlist push unavailable');
 });
 if(ctx.waitUntil)ctx.waitUntil(work);
}


async function chatAPI(req,url,db,u,ctx){
  const read=req.method==='GET',qs=url.searchParams;
  if(!read&&req.method!=='POST')return profileError('method',405);
  if(req.headers.get('origin')&&req.headers.get('origin')!==url.origin)return profileError('origin',403);
  if(req.headers.get('sec-fetch-site')==='cross-site')return profileError('origin',403);
  let b;
  if(!read){
    if(req.headers.get('content-type')?.split(';')[0]!=='application/json')return profileError('json',415);
    if(Number(req.headers.get('content-length'))>16384)return profileError('too_large',413);
    try{
      const reader=req.body.getReader(),dec=new TextDecoder('utf-8',{fatal:true});
      let raw='',size=0;
      for(;;){
        const {done,value}=await reader.read();
        if(done)break;
        size+=value.byteLength;
        if(size>16384){await reader.cancel();return profileError('too_large',413)}
        raw+=dec.decode(value,{stream:true});
      }
      b=JSON.parse(raw+dec.decode());
    }catch{return profileError('bad_input')}
  }
  const self=u.id,uid=read?qs.get('peer'):b?.peer,now=Date.now();
  if((read?Number(qs.get('owner')):b?.owner)!==self)return profileError('account_changed',409);
  if(url.pathname==='/api/chat/push')return deviceAPI(req,db,u,b);
  if((!read||uid!==null)&&!isUid(uid))return profileError('bad_target');
  await directoryEntry(db,self);
  await ensureChat(db);
  if(read&&qs.has('avatars')){
    const ids=qs.get('avatars').split(',');
    if(ids.length>8||!ids.every(isUid))return profileError('bad_input');
    const data=await db.prepare('SELECT h.uid AS id,p.avatar AS ava,p.revision AS revision'+chatDirectory+chatWhere+
      ' AND h.uid IN (SELECT value FROM json_each(?2))').bind(self,JSON.stringify(ids)).all();
    return profileResult({avatars:data.results});
  }
  // Restrict both the conversation list and each message operation to accepted friends.
  let lo,hi,other;
  if(uid){
    const peer=await db.prepare('SELECT h.user_id AS id'+chatDirectory+chatWhere+' AND h.uid=?2').bind(self,uid).first();
    if(!peer)return profileError('not_friends',403);
    other=peer.id;lo=Math.min(self,other);hi=Math.max(self,other);
  }
  if(read){
    const before=Number(qs.get('before')||0);
    if(!chatNumber(before)||before&&!uid)return profileError('bad_input');
    const ops=[];
    if(!before)ops.push(db.prepare(`SELECT h.uid AS id,h.handle,
       COALESCE(p.name,'WebHead') AS name,COALESCE(p.revision,0) AS revision,
       CASE WHEN length(p.avatar)>2 THEN 'custom' ELSE COALESCE(p.avatar,'a1') END AS ava,
       m.id AS mid,m.sender=?1 AS mine,substr(m.body,1,160) AS preview,
       m.title_key AS k,m.episode AS ep,m.sent_at AS at,
       (SELECT count(*) FROM wl_messages n WHERE n.lo=f.lo AND n.hi=f.hi AND n.sender=h.user_id AND n.id>coalesce(v.seen,0)) AS unread,
       coalesce(r.active,0)>?2 AS online,coalesce(r.typing,0)>?3 AS typing,coalesce(r.seen,0) AS readTo
       ${chatDirectory}
       LEFT JOIN wl_messages m ON m.id=(SELECT id FROM wl_messages a WHERE a.lo=f.lo AND a.hi=f.hi ORDER BY id DESC LIMIT 1)
       LEFT JOIN wl_chat_views v ON v.viewer=?1 AND v.peer=h.user_id
       LEFT JOIN wl_chat_views r ON r.viewer=h.user_id AND r.peer=?1
       ${chatWhere} ORDER BY m.id DESC,h.handle`).bind(self,now-48000,now));
    if(uid)ops.push(db.prepare(`SELECT id,sender=?3 AS mine,body AS text,title_key AS k,episode AS ep,sent_at AS at,
      CASE WHEN ?3=lo THEN heart_lo ELSE heart_hi END AS liked,
      CASE WHEN ?3=lo THEN heart_hi ELSE heart_lo END AS likedByPeer
      FROM wl_messages WHERE lo=?1 AND hi=?2 AND ${allowedPair} AND (?4=0 OR id<?4)
      ORDER BY id DESC LIMIT 51`).bind(lo,hi,self,before));
    const data=await db.batch(ops);
    const people=before?undefined:data[0].results;
    if(people&&uid&&!people.some(p=>p.id===uid))return profileError('not_friends',403);
    const rows=uid?data[data.length-1].results:[];
    return profileResult({people,peer:uid,messages:rows.slice(0,50).reverse(),older:rows.length>50});
  }
  if(b.action==='send'){
    if(typeof b.text!=='string'||b.text.length>2000||b.text.includes('\0')||typeof b.nonce!=='string'||!/^[a-f0-9]{32}$/.test(b.nonce))return profileError('bad_input');
    const text=b.text.trim(),k=b.media?.k??null,ep=b.media?.ep??0;
    if(b.media!=null&&(typeof k!=='string'||!Object.hasOwn(MOVIE_MINUTES,k)||
        !chatNumber(ep)||ep>(EPISODES[k]||0)))return profileError('bad_media');
    if(!text&&!k)return profileError('empty');
    // A retry after a dropped response reuses the same nonce. Check membership in the write as well.
    const [write,stored]=await db.batch([
      db.prepare(`INSERT INTO wl_messages(lo,hi,sender,nonce,body,title_key,episode,sent_at)
       SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE ${allowedPair}
       AND (SELECT count(*) FROM wl_messages WHERE sender=?3 AND sent_at>?9)<20
       ON CONFLICT(sender,nonce) DO NOTHING`).bind(lo,hi,self,b.nonce,text,k,ep||null,now,now-10000),
      db.prepare(`SELECT id,sent_at AS at,body AS text,title_key AS k,episode AS ep FROM wl_messages
       WHERE lo=?1 AND hi=?2 AND sender=?3 AND nonce=?4 AND ${allowedPair}`).bind(lo,hi,self,b.nonce),
      db.prepare(`UPDATE wl_chat_views SET typing=0 WHERE viewer=?3 AND peer=?4 AND ${allowedPair}`).bind(lo,hi,self,other)
    ]);
    const row=stored.results[0];
    if(!row)return profileError('slow_down',429);
    if(row.text!==text||row.k!==k||(row.ep||0)!==ep)return profileError('duplicate',409);
    if(write.meta.changes)notifyLater(ctx,db,self,other,'message',row.id);
    return profileResult({message:{...row,mine:1,liked:0,likedByPeer:0}},write.meta.changes?201:200);
  }
  if(b.action==='view'){
    if(!chatNumber(b.seen)||typeof b.typing!=='boolean')return profileError('bad_input');
    const r=await db.prepare(`INSERT INTO wl_chat_views(viewer,peer,seen,active,typing)
      SELECT ?3,?4,?5,?6,?7 WHERE ${allowedPair}
      AND (?5=0 OR EXISTS(SELECT 1 FROM wl_messages WHERE lo=?1 AND hi=?2 AND id=?5))
      ON CONFLICT(viewer,peer) DO UPDATE SET seen=max(wl_chat_views.seen,excluded.seen),
        active=max(wl_chat_views.active,excluded.active),typing=excluded.typing`)
      .bind(lo,hi,self,other,b.seen,now,b.typing?now+6500:0).run();
    if(b.typing&&r.meta.changes)notifyLater(ctx,db,self,other,'typing');
    return r.meta.changes?profileResult({ok:true}):profileError('not_found',404);
  }
  if(b.action==='heart'){
    if(!chatNumber(b.id)||!b.id||typeof b.on!=='boolean')return profileError('bad_input');
    const field=lo===self?'heart_lo':'heart_hi';
    const r=await db.prepare(`UPDATE wl_messages SET ${field}=?4 WHERE lo=?1 AND hi=?2 AND id=?3 AND ${allowedPair}`).bind(lo,hi,b.id,Number(b.on)).run();
    return r.meta.changes?profileResult({ok:true}):profileError('not_found',404);
  }
  return profileError('bad_input');
}

export async function onRequest(ctx) {
  const {request:req,env}=ctx;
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

    // Optional demo cache. No account data, no progress writes and no upstream requests.
    if(p[0]==='demo' && M==='GET'){
      const output=Object.create(null);
      const rows=await env.DB.prepare('SELECT movie_key,json FROM tmdb_cache WHERE movie_key IN (SELECT key FROM json_each(?1))').bind(JSON.stringify(MOVIE_MINUTES)).all();
      for(const row of rows.results){
        try{
          const d=JSON.parse(row.json),k=row.movie_key;
          if(((k.startsWith('pr-')||k==='hp-hbo')&&!FIXED_IDS[k])||!d.found||!Number.isSafeInteger(d.id)||(FIXED_IDS[k]&&FIXED_IDS[k]!==d.id))continue;
          const {id,title,poster,backdrop,overview,rating,runtime,release,trailer}=d;
          output[k]={found:true,id,title,poster,backdrop,overview,rating,runtime,release,trailer};
        }catch{}
      }
      return J(output,200,{'Cache-Control':'public, max-age=300'});
    }

    // AUTHENTICATION
    const u = await user(req, env);

    if (p[0] === 'chat' && (p.length===1 || url.pathname==='/api/chat/push')) {
      if (!u) return profileError('auth',401);
      return await chatAPI(req,url,env.DB,u,ctx);
    }

    if (!u) {
      return J({ error: 'auth' }, 401);
    }

    if(['progress','reset-series','friends','profile'].includes(p[0]))await ensureEpisodes(env.DB);
    if (p[0] === 'friends') return await friendAPI(req,url,env.DB,u);
    if (p[0] === 'profile') return await handleProfile(req,url,env.DB,u);
    if (p[0] === 'me') {
      return J(u);
    }

    // This route is deliberately separate from the legacy unscoped DELETE.
    if(p[0]==='reset-series' && M==='POST'){
      if(req.headers.get('origin') && req.headers.get('origin')!==url.origin)return profileError('origin',403);
      if(req.headers.get('content-type')?.split(';')[0]!=='application/json')return profileError('json',415);
      const b=await req.json().catch(()=>null);
      if(b?.owner!==u.id)return profileError('account_changed',409);
      if(typeof b.series!=='string'||!Object.hasOwn(PACKS,b.series))return profileError('bad_collection');
      const pack=PACKS[b.series];
      const keys=JSON.stringify(pack.minutes);
      const tables=Object.keys(pack.minutes).some(k=>EPISODES[k])?['pr_episode_picks','pr_episodes','progress']:['progress'];
      await env.DB.batch(tables.map(table=>env.DB.prepare(
        'DELETE FROM '+table+' WHERE user_id=?1 AND movie_key IN (SELECT key FROM json_each(?2))'
      ).bind(u.id,keys)));
      return J({ok:1,series:b.series});
    }
    if (p[0] === 'progress') {
      if(M==='GET'){
        const {results}=await env.DB.prepare(`SELECT p.movie_key k,p.watched w,p.fav f,p.rating r,p.note n,p.watched_at d,
          ep.completed ep, x.picks picks FROM progress p
          LEFT JOIN pr_episodes ep ON ep.user_id=p.user_id AND ep.movie_key=p.movie_key
          LEFT JOIN pr_episode_picks x ON x.user_id=p.user_id AND x.movie_key=p.movie_key
          WHERE p.user_id=?1 AND p.movie_key IN (SELECT key FROM json_each(?2))`).bind(u.id,JSON.stringify(MOVIE_MINUTES)).all();
        for(const row of results){
          if(row.picks) row.picks=JSON.parse(row.picks);
          if(row.k==='hp-hbo'&&row.n){
            try{
              const saved=JSON.parse(row.n);
              if(Array.isArray(saved?.info)){row.info=saved.info;row.n=saved.note||''}
            }catch{/* Plain season notes remain readable. */}
          }
        }
        return J(results);
      }
      if(M==='DELETE')return profileError('choose_collection',400);
      if(M==='PUT'&&p[1]){
        const k=p[1];
        if(!Object.hasOwn(MOVIE_MINUTES,k)||p.length!==2)return profileError('unknown_movie');
        if(req.headers.get('origin') && req.headers.get('origin')!==url.origin)return profileError('origin',403);
        const b=await req.json().catch(()=>null);
        if(!b|| (b.owner!==undefined&&b.owner!==u.id))return profileError('account_changed',409);
        const limit=EPISODES[k]||0;
        if(limit&&b.owner!==u.id)return profileError('account_changed',409);
        let done=!!b.w, picks=[];
        if(limit){
          // Older releases stored a count of consecutive episodes.
          if(Array.isArray(b.picks)){
            if(b.picks.length>limit||b.picks.some(i=>!Number.isInteger(i)||i<1||i>limit)||
              new Set(b.picks).size!==b.picks.length)return profileError('bad_episode');
            picks=b.picks.slice().sort((a,b)=>a-b);
            if(done!==(picks.length===limit))return profileError('bad_episode');
          }else{
            if(b.picks!=null)return profileError('bad_episode');
            const count=done?limit:(b.ep??0);
            if(!Number.isInteger(count)||count<0||count>limit)return profileError('bad_episode');
            picks=Array.from({length:count},(_,i)=>i+1);
            done=count===limit;
          }
        }
        if(k==='hp-hbo'&&picks.some(i=>hpRelease[i-1]>Date.now()))return profileError('episode_not_released');
        const update=env.DB.prepare(`
          INSERT INTO progress(user_id,movie_key,watched,fav,rating,note,watched_at)
          VALUES(?1,?2,?3,?4,?5,?6,?7)
          ON CONFLICT(user_id,movie_key) DO UPDATE SET
          watched=?3,fav=?4,rating=?5,note=?6,watched_at=?7
        `).bind(u.id,k,done?1:0,b.f?1:0,b.r||null,k==='hp-hbo'?hpNotes(b,picks):String(b.n||'').slice(0,2000),done?(b.d||null):null);
        if(!limit) await update.run();
        else{
          const partial=!done&&picks.length;
          const counter=partial?env.DB.prepare(`INSERT INTO pr_episodes(user_id,movie_key,completed) VALUES(?1,?2,?3)
            ON CONFLICT(user_id,movie_key) DO UPDATE SET completed=excluded.completed`).bind(u.id,k,picks.length):
            env.DB.prepare('DELETE FROM pr_episodes WHERE user_id=?1 AND movie_key=?2').bind(u.id,k);
          const positions=partial?env.DB.prepare(`INSERT INTO pr_episode_picks(user_id,movie_key,picks) VALUES(?1,?2,?3)
            ON CONFLICT(user_id,movie_key) DO UPDATE SET picks=excluded.picks`).bind(u.id,k,JSON.stringify(picks)):
            env.DB.prepare('DELETE FROM pr_episode_picks WHERE user_id=?1 AND movie_key=?2').bind(u.id,k);
          await env.DB.batch([update,counter,positions]);
        }
        return J({ok:1});
      }
    }

    // TMDB MOVIES AND POSTERS
    if (p[0] === 'movie') {
      const k = url.searchParams.get('k');
      const q = url.searchParams.get('q');
      const y = url.searchParams.get('y');

      if (!k || !q || !Object.hasOwn(MOVIE_MINUTES,k) || ((k.startsWith('pr-')||k==='hp-hbo')&&!FIXED_IDS[k])) {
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

          if (data?.found && data.poster && (!FIXED_IDS[k] || data.id===FIXED_IDS[k])) {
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
        if(cached)return J(cached);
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

        // A title search alone confuses remakes and sequels.
        let hit=FIXED_IDS[k]?{id:FIXED_IDS[k]}:null;
        if(!hit){
        // SEARCH MOVIE
        const s = await T(
          `/search/movie?query=${encodeURIComponent(q)}&include_adult=false`
        );

        hit =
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

        }
        if (!hit) {
          return J({ found: false });
        }

        // MOVIE DETAILS
        const d = await T(
          `/movie/${hit.id}?append_to_response=videos`
        );

        if(d.id!==hit.id)return J(cached||{found:false});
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

/* Web Push for the single-file Pages build. @block65/webcrypto-web-push 2.0.0 + uint8array-extras 1.6.0.
   esbuild handler.js --bundle --platform=browser --target=es2022 --format=iife --global-name=WebPush
   handler.js exports buildPushPayload from @block65/webcrypto-web-push.

Copyright 2024 Block65 Pte Ltd

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

MIT License

Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/
var WebPush = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // handler.js
  var handler_exports = {};
  __export(handler_exports, {
    buildPushPayload: () => buildPushPayload
  });

  // node_modules/uint8array-extras/index.js
  var objectToString = Object.prototype.toString;
  var uint8ArrayStringified = "[object Uint8Array]";
  var arrayBufferStringified = "[object ArrayBuffer]";
  function isType(value, typeConstructor, typeStringified) {
    if (!value) {
      return false;
    }
    if (value.constructor === typeConstructor) {
      return true;
    }
    return objectToString.call(value) === typeStringified;
  }
  function isUint8Array(value) {
    return isType(value, Uint8Array, uint8ArrayStringified);
  }
  function isArrayBuffer(value) {
    return isType(value, ArrayBuffer, arrayBufferStringified);
  }
  function isUint8ArrayOrArrayBuffer(value) {
    return isUint8Array(value) || isArrayBuffer(value);
  }
  function toUint8ArrayIfArrayBuffer(value) {
    return isArrayBuffer(value) ? new Uint8Array(value) : value;
  }
  function assertUint8ArrayOrArrayBuffer(value) {
    if (!isUint8ArrayOrArrayBuffer(value)) {
      throw new TypeError(`Expected \`Uint8Array\` or \`ArrayBuffer\`, got \`${typeof value}\``);
    }
  }
  function toUint8Array(value) {
    if (value instanceof ArrayBuffer) {
      return new Uint8Array(value);
    }
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    throw new TypeError(`Unsupported value, got \`${typeof value}\`.`);
  }
  function concatUint8Arrays(arrays, totalLength) {
    if (arrays.length === 0) {
      return new Uint8Array(0);
    }
    totalLength ??= arrays.reduce((accumulator, currentValue) => accumulator + currentValue.byteLength, 0);
    const returnValue = new Uint8Array(totalLength);
    let offset = 0;
    for (let array of arrays) {
      assertUint8ArrayOrArrayBuffer(array);
      array = toUint8ArrayIfArrayBuffer(array);
      returnValue.set(array, offset);
      offset += array.length;
    }
    return returnValue;
  }
  var cachedDecoders = {
    utf8: new globalThis.TextDecoder("utf8")
  };
  function assertString(value) {
    if (typeof value !== "string") {
      throw new TypeError(`Expected \`string\`, got \`${typeof value}\``);
    }
  }
  var cachedEncoder = new globalThis.TextEncoder();
  function stringToUint8Array(string) {
    assertString(string);
    return cachedEncoder.encode(string);
  }
  function base64ToBase64Url(base64) {
    return base64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }
  function base64UrlToBase64(base64url) {
    const base64 = base64url.replaceAll("-", "+").replaceAll("_", "/");
    const padding = (4 - base64.length % 4) % 4;
    return base64 + "=".repeat(padding);
  }
  var MAX_BLOCK_SIZE = 65535;
  function uint8ArrayToBase64(array, { urlSafe = false } = {}) {
    assertUint8ArrayOrArrayBuffer(array);
    array = toUint8ArrayIfArrayBuffer(array);
    let base64 = "";
    for (let index = 0; index < array.length; index += MAX_BLOCK_SIZE) {
      const chunk = array.subarray(index, index + MAX_BLOCK_SIZE);
      base64 += globalThis.btoa(String.fromCodePoint.apply(void 0, chunk));
    }
    return urlSafe ? base64ToBase64Url(base64) : base64;
  }
  function base64ToUint8Array(base64String) {
    assertString(base64String);
    return Uint8Array.from(globalThis.atob(base64UrlToBase64(base64String)), (x) => x.codePointAt(0));
  }
  var byteToHexLookupTable = Array.from({ length: 256 }, (_, index) => index.toString(16).padStart(2, "0"));

  // node_modules/@block65/webcrypto-web-push/dist/lib/utils.js
  function encodeRecordSize(size) {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, size);
    return bytes;
  }
  function invariant(condition, message) {
    if (!condition) {
      throw new Error(message);
    }
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/client-keys.js
  async function deriveClientKeys(sub) {
    const bytes = base64ToUint8Array(sub.keys.p256dh);
    const authSecretBytes = base64ToUint8Array(sub.keys.auth);
    invariant(bytes.byteLength === 65 && bytes[0] === 4, "Subscription p256dh is not an uncompressed P-256 point");
    invariant(authSecretBytes.byteLength === 16, "Subscription auth secret is not 16 bytes");
    return {
      publicKeyBytes: bytes,
      publicKey: await crypto.subtle.importKey("raw", bytes, {
        name: "ECDH",
        namedCurve: "P-256"
      }, false, []),
      authSecretBytes
    };
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/hkdf.js
  function createHMAC(data) {
    const keyPromise = crypto.subtle.importKey("raw", data, {
      name: "HMAC",
      hash: "SHA-256"
    }, false, ["sign"]);
    return {
      hash: async (input) => {
        const k = await keyPromise;
        return crypto.subtle.sign("HMAC", k, input);
      }
    };
  }
  async function hkdf(salt, ikm) {
    const prkhPromise = createHMAC(salt).hash(ikm).then((prk) => createHMAC(prk));
    return {
      extract: async (info, len) => {
        const prkh = await prkhPromise;
        const blocks = await Array.from({ length: Math.ceil(len / 32) }, (_, i) => i).reduce(async (acc, i) => {
          const previous = await acc;
          const hash = await prkh.hash(new Uint8Array([...previous.at(-1) ?? [], ...info, i + 1]));
          return [...previous, new Uint8Array(hash)];
        }, Promise.resolve([]));
        return concatUint8Arrays(blocks).slice(0, len);
      }
    };
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/info.js
  function createKeyInfo(clientPublic, serverPublic) {
    return new Uint8Array([
      ...stringToUint8Array("WebPush: info\0"),
      ...clientPublic,
      ...serverPublic
    ]);
  }
  function createInfo(type) {
    return stringToUint8Array(`Content-Encoding: ${type}\0`);
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/local-keys.js
  async function generateLocalKeys() {
    const keyPair = await crypto.subtle.generateKey({
      name: "ECDH",
      namedCurve: "P-256"
    }, false, ["deriveBits"]);
    return {
      privateKey: keyPair.privateKey,
      publicKeyBytes: new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey))
    };
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/salt.js
  async function getSalt() {
    return crypto.getRandomValues(new Uint8Array(16));
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/encrypt.js
  var recordSize = 4096;
  var headerSize = 21 + 65;
  var maxPlaintextSize = recordSize - headerSize - 17;
  async function encryptNotification(subscription, plaintext, options = {}) {
    invariant(plaintext.byteLength <= maxPlaintextSize, `Payload is ${plaintext.byteLength} bytes, the maximum is ${maxPlaintextSize}`);
    const clientKeys = await deriveClientKeys(subscription);
    const salt = await getSalt();
    const localKeys = await generateLocalKeys();
    const sharedSecret = await crypto.subtle.deriveBits({
      name: "ECDH",
      public: clientKeys.publicKey
    }, localKeys.privateKey, 256);
    const keyInfo = createKeyInfo(clientKeys.publicKeyBytes, localKeys.publicKeyBytes);
    const cekInfo = createInfo("aes128gcm");
    const nonceInfo = createInfo("nonce");
    const ikmHkdf = await hkdf(clientKeys.authSecretBytes, sharedSecret);
    const ikm = await ikmHkdf.extract(keyInfo, 32);
    const messageHkdf = await hkdf(salt, ikm);
    const cekBytes = await messageHkdf.extract(cekInfo, 16);
    const nonceBytes = await messageHkdf.extract(nonceInfo, 12);
    const cekCryptoKey = await crypto.subtle.importKey("raw", cekBytes, {
      name: "AES-GCM",
      length: 128
    }, false, ["encrypt"]);
    const padTo = options.pad ?? true ? maxPlaintextSize : plaintext.byteLength;
    const padded = new Uint8Array(padTo + 1);
    padded.set(plaintext);
    padded[plaintext.byteLength] = 2;
    const encrypted = await crypto.subtle.encrypt({
      name: "AES-GCM",
      iv: nonceBytes
    }, cekCryptoKey, padded);
    return new Uint8Array([
      ...salt,
      ...encodeRecordSize(recordSize),
      localKeys.publicKeyBytes.byteLength,
      ...localKeys.publicKeyBytes,
      ...new Uint8Array(encrypted)
    ]);
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/base64.js
  function encodeBase64Url(value) {
    return uint8ArrayToBase64(toUint8Array(value), { urlSafe: true });
  }
  function objectToBase64Url(obj) {
    return encodeBase64Url(stringToUint8Array(JSON.stringify(obj)));
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/jwt.js
  async function sign(payload, key) {
    const headerStr = objectToBase64Url({
      typ: "JWT",
      alg: "ES256"
    });
    const payloadStr = objectToBase64Url({
      iat: Math.floor(Date.now() / 1e3),
      ...payload
    });
    const dataStr = `${headerStr}.${payloadStr}`;
    const signature = await crypto.subtle.sign({
      name: "ECDSA",
      hash: "SHA-256"
    }, key, stringToUint8Array(dataStr));
    return `${dataStr}.${encodeBase64Url(signature)}`;
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/vapid.js
  async function vapidHeaders(subscription, vapid) {
    invariant(vapid.subject, "Vapid subject is empty");
    invariant(vapid.privateKey, "Vapid private key is empty");
    invariant(vapid.publicKey, "Vapid public key is empty");
    const endpoint = new URL(subscription.endpoint);
    invariant(endpoint.protocol === "https:", `Subscription endpoint is not https: ${endpoint.protocol}`);
    const vapidPublicKeyBytes = base64ToUint8Array(vapid.publicKey);
    const publicKey = await crypto.subtle.importKey("jwk", {
      kty: "EC",
      crv: "P-256",
      x: encodeBase64Url(vapidPublicKeyBytes.slice(1, 33)),
      y: encodeBase64Url(vapidPublicKeyBytes.slice(33, 65)),
      d: vapid.privateKey
    }, {
      name: "ECDSA",
      namedCurve: "P-256"
    }, false, ["sign"]);
    const jwt = await sign({
      aud: endpoint.origin,
      exp: Math.floor(Date.now() / 1e3) + 12 * 60 * 60,
      sub: vapid.subject
    }, publicKey);
    return {
      headers: {
        authorization: `vapid t=${jwt}, k=${vapid.publicKey}`
      }
    };
  }

  // node_modules/@block65/webcrypto-web-push/dist/lib/payload.js
  async function buildPushPayload(message, subscription, vapid) {
    const { headers } = await vapidHeaders(subscription, vapid);
    const body = await encryptNotification(subscription, stringToUint8Array(
      // if its a primitive, convert to string, otherwise stringify
      typeof message.data === "string" || typeof message.data === "number" ? message.data.toString() : JSON.stringify(message.data)
    ));
    return {
      headers: {
        ...headers,
        ttl: (message.options?.ttl || 60).toString(),
        ...message.options?.urgency && {
          urgency: message.options.urgency
        },
        ...message.options?.topic && {
          topic: message.options.topic
        },
        "content-encoding": "aes128gcm",
        "content-length": body.byteLength.toString(),
        "content-type": "application/octet-stream"
      },
      method: "post",
      body
    };
  }
  return __toCommonJS(handler_exports);
})();
