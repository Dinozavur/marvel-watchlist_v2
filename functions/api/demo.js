// Public, read-only view of the existing movie metadata cache.
const image = value => typeof value === 'string' &&
  /^https:\/\/image\.tmdb\.org\/t\/p\/(?:w500|w1280)\/[a-zA-Z0-9_-]+\.(?:jpg|jpeg|png|webp)$/.test(value) ? value : null;

export async function onRequestGet({env}) {
  const movies = Object.create(null);
  try {
    const {results}=await env.DB.prepare(
      'SELECT movie_key, json FROM tmdb_cache ORDER BY fetched DESC LIMIT 200'
    ).all();
    for(const row of results){
      if(!/^(?:p[1-5]|up|sp|sony|xmen|ot)-[0-9]{1,3}$/.test(row.movie_key))continue;
      let d;
      try{d=JSON.parse(row.json)}catch{continue}
      if(d?.found!==true)continue;
      movies[row.movie_key]={
        found:true,
        id:Number.isSafeInteger(d.id)&&d.id>0?d.id:null,
        poster:image(d.poster),backdrop:image(d.backdrop),
        overview:typeof d.overview==='string'?d.overview.slice(0,2400):'',
        runtime:Number.isFinite(d.runtime)?d.runtime:null,
        rating:Number.isFinite(d.rating)?d.rating:null,
        release:typeof d.release==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(d.release)?d.release:null,
        trailer:typeof d.trailer==='string'&&/^[a-zA-Z0-9_-]{11}$/.test(d.trailer)?d.trailer:null
      };
    }
  } catch {
    return Response.json({error:'catalog_unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});
  }
  return Response.json(movies,{headers:{'Cache-Control':'no-store'}});
}
