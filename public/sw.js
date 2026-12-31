// Online first. Never cache sessions, profiles or API responses.
self.addEventListener('fetch',event=>{
  const r=event.request,u=new URL(r.url);
  if(r.mode!=='navigate'||r.method!=='GET'||u.origin!==self.location.origin||!['/','/index.html'].includes(u.pathname))return;
  event.respondWith(fetch(r).catch(()=>new Response(`<!doctype html><html lang="bg"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Marvel Watchlist</title><style>body{background:#09090b;color:white;display:grid;place-items:center;min-height:90vh;text-align:center;font:16px system-ui}a{display:inline-block;background:#e23636;border-radius:12px;padding:12px 20px;text-decoration:none;color:white}</style><main><h1>Marvel Watchlist</h1><p>Провери връзката с интернет.</p><a href="/">Опитай отново</a></main></html>`,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}})));
});

// Activate this version for already installed home screen apps.
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));

self.addEventListener('push',event=>{
 let data={};
 try{data=event.data?.json()||{}}catch{}
 const peer=/^[a-f0-9]{24}$/.test(data.peer)?data.peer:'';
 const typing=data.kind==='typing',bg=data.lang!=='en';
 const body=data.kind==='test'?(bg?'Пробното известие пристигна.':'Your test notification arrived.'):
            typing?(bg?'Приятел ти пише…':'A friend is typing…'):
                   (bg?'Имаш ново съобщение.':'You have a new message.');
 event.waitUntil(self.registration.showNotification('Watchlist · '+(bg?'Чат':'Chat'),{
  body,lang:bg?'bg':'en',icon:'/watch-192.png',tag:'watchlist-chat-'+peer,
  data:{peer},renotify:!typing,silent:typing
 }));
});
self.addEventListener('notificationclick',event=>{
 event.notification.close();
 const id=event.notification.data?.peer;
 const peer=/^[a-f0-9]{24}$/.test(id)?id:'';
 const href=new URL(peer?'/#/chat/'+peer:'/',self.location.origin).href;
 event.waitUntil((async()=>{
  const windows=await self.clients.matchAll({type:'window',includeUncontrolled:true});
  const page=windows.find(c=>new URL(c.url).origin===self.location.origin&&new URL(c.url).pathname==='/');
  if(page){
   try{
    await page.focus();
    if(peer)page.postMessage({type:'watchlist-chat',peer});
    return;
   }catch{}
  }
  await self.clients.openWindow(href);
 })());
});
