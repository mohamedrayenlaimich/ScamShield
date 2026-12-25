var CACHE_NAME = "scamshield-shell-v6";
var APP_SHELL = [
  "/app/",
  "/app/index.html",
  "/app/style.css?v=6",
  "/app/app.js?v=6",
  "/app/manifest.webmanifest?v=6",
  "/app/icons/icon-192.svg",
  "/app/icons/icon-512.svg"
];

function cachePut(request, response) {
  if (!response || !response.ok) {
    return;
  }
  var copy = response.clone();
  caches.open(CACHE_NAME).then(function (cache) {
    cache.put(request, copy);
  });
}

function cacheFirst(request) {
  return caches
    .match(request)
    .then(function (cached) {
      if (cached) {
        return cached;
      }
      return fetch(request).then(function (response) {
        cachePut(request, response);
        return response;
      });
    })
    .catch(function () {
      return caches.match(request).then(function (cached) {
        return cached || Response.error();
      });
    });
}

function networkFirst(request, fallbackUrl) {
  return fetch(request)
    .then(function (response) {
      cachePut(request, response);
      return response;
    })
    .catch(function () {
      return caches
        .match(request)
        .then(function (cached) {
          if (cached) {
            return cached;
          }
          if (fallbackUrl) {
            return caches.match(fallbackUrl);
          }
          return caches.match(request, { ignoreSearch: true });
        })
        .then(function (cached) {
          return cached || Response.error();
        });
    });
}

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then(function (cache) {
        return cache.addAll(APP_SHELL);
      })
      .then(function () {
        return self.skipWaiting();
      })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches
      .keys()
      .then(function (keys) {
        return Promise.all(
          keys
            .filter(function (key) {
              return key !== CACHE_NAME;
            })
            .map(function (key) {
              return caches.delete(key);
            })
        );
      })
      .then(function () {
        return self.clients.claim();
      })
  );
});

self.addEventListener("fetch", function (event) {
  var request = event.request;

  if (request.method !== "GET") {
    return;
  }

  var url = new URL(request.url);
  if (url.origin !== self.location.origin) {
    return;
  }

  // Never cache API answers. /check/* and /health always go to the network.
  if (url.pathname.indexOf("/app/") !== 0) {
    return;
  }

  if (request.mode === "navigate") {
    event.respondWith(networkFirst(request, "/app/index.html"));
    return;
  }

  if (url.pathname.indexOf("/app/icons/") === 0) {
    event.respondWith(cacheFirst(request));
    return;
  }

  event.respondWith(networkFirst(request));
});
