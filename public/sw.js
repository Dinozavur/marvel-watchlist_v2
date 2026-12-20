// Online first. Never cache sessions, profiles or API responses.
self.addEventListener('fetch',event=>{
  const r=event.request,u=new URL(r.url);
  if(r.mode!=='navigate'||r.method!=='GET'||u.origin!==self.location.origin||!['/','/index.html'].includes(u.pathname))return;
  event.respondWith(fetch(r).catch(()=>new Response(`<!doctype html><html lang="bg"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Marvel Watchlist</title><style>body{background:#09090b;color:white;display:grid;place-items:center;min-height:90vh;text-align:center;font:16px system-ui}a{display:inline-block;background:#e23636;border-radius:12px;padding:12px 20px;text-decoration:none;color:white}</style><main><h1>Marvel Watchlist</h1><p>Провери връзката с интернет.</p><a href="/">Опитай отново</a></main></html>`,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}})));
});
