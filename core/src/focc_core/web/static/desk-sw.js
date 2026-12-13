/* Desk service worker: push + notification click only. No fetch handler, no caching. */
self.addEventListener('install', function(){ self.skipWaiting(); });
self.addEventListener('activate', function(e){ e.waitUntil(self.clients.claim()); });

self.addEventListener('push', function(event){
  var d = {};
  try { d = event.data ? event.data.json() : {}; } catch(e) { d = {title: 'Desk', body: event.data ? event.data.text() : ''}; }
  event.waitUntil(self.registration.showNotification(d.title || 'New Desk card', {
    body: d.body || '', icon: '/desk-icon-192.png', badge: '/desk-icon-192.png',
    tag: d.tag || undefined, data: {url: d.url || '/desk'}
  }));
});

self.addEventListener('notificationclick', function(event){
  event.notification.close();
  var url = new URL((event.notification.data && event.notification.data.url) || '/desk', self.location.origin).href;
  event.waitUntil(self.clients.matchAll({type: 'window', includeUncontrolled: true}).then(function(list){
    for (var c of list) {
      if (c.url.indexOf('/desk') !== -1 && 'focus' in c) {
        return c.navigate(url).then(function(w){ return (w || c).focus(); }).catch(function(){ return c.focus(); });
      }
    }
    return self.clients.openWindow(url);
  }));
});
