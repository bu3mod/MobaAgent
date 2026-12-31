self.addEventListener('install',e=>{e.waitUntil(caches.open('moba-v1').then(c=>c.addAll(['.','index.html','manifest.webmanifest','icon.svg'])))});
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);
 if(u.pathname.startsWith('/api/'))return;
 e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)))});
