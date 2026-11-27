"use strict";

self.addEventListener("install", event => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", event => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", event => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch {
    payload = {};
  }

  event.waitUntil(self.registration.showNotification(payload.title || "Airavata Management Software", {
    body: payload.body || "A reminder is due. Open the tracker to view it.",
    icon: "/airavata-mark.png",
    badge: "/airavata-mark.png",
    tag: "airavata-reminder",
    renotify: false,
    requireInteraction: true,
    data: { url: payload.url || "/#notifications" },
    actions: [{ action: "open", title: "Open reminders" }]
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const targetUrl = new URL(event.notification.data?.url || "/#notifications", self.location.origin).href;

  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(windowClients => {
    const existing = windowClients.find(client => new URL(client.url).origin === self.location.origin);
    if (existing) return existing.navigate(targetUrl).then(client => client?.focus());
    return self.clients.openWindow(targetUrl);
  }));
});
