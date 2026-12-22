// SPDX-License-Identifier: Apache-2.0
// Home-screen web app. A push only ever says "something needs you"; the page opens the sealed envelope itself.
self.addEventListener('install', (e) => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('push', (e) => {
  let title = 'Trigpoint'; try { title = (e.data && e.data.json().agent) || title; } catch (_) {}
  e.waitUntil(self.registration.showNotification(title + ': something needs you', { body: 'Open to see it. It came sealed from your computer.', icon: '/img/icon-192.png', tag: 'needs-you' }));
});
self.addEventListener('notificationclick', (e) => { e.notification.close(); e.waitUntil(self.clients.openWindow('/phone/')); });
